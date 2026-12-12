from types import SimpleNamespace

import pytest

from riscv2x86_py.atomic_metadata_ingress import decode_atomic_operation
from riscv2x86_py.cfg import CFGResult, build_cfg_from_blocks
from riscv2x86_py.candidate_plans import generate_candidate_plans
from riscv2x86_py.pcode_ir import CanonicalAtomicOperation, from_lifted
from riscv2x86_py.phase6c_constraints import TargetEnvironment, derive_target_constraints
from riscv2x86_py.phase6d_common import (
    CompilerCapabilityModel, TargetSemanticCatalog, run_semantic_proof_gate,
)
from riscv2x86_py.runtime_facts import (
    AtomicMemoryObjectRuntimeFact,
    TranslationRuntimeFacts,
)
from riscv2x86_py.schema import AsmFragment, AsmOperand
from riscv2x86_py.source_model import (
    SourceAtomicRmwOperation,
    SourceMemoryOrdering,
    build_source_semantic_model,
)


def _amo_word(*, funct5=0, width=64, aq=False, rl=False, rd=10, rs1=11, rs2=10):
    funct3 = 0b011 if width == 64 else 0b010
    return (funct5 << 27) | (int(aq) << 26) | (int(rl) << 25) | \
        (rs2 << 20) | (rs1 << 15) | (funct3 << 12) | (rd << 7) | 0x2f


@pytest.mark.parametrize("width", [32, 64])
@pytest.mark.parametrize("aq,rl,before,after", [
    (False, False, "relaxed", "relaxed"),
    (True, False, "relaxed", "acquire"),
    (False, True, "release", "relaxed"),
    (True, True, "release", "acquire"),
])
def test_decoder_emits_typed_width_and_ordering(width, aq, rl, before, after):
    decoded = decode_atomic_operation(
        _amo_word(width=width, aq=aq, rl=rl).to_bytes(4, "little"),
        xlen_bits=64,
    )
    assert decoded is not None
    assert decoded.operation_kind == "fetch_add"
    assert decoded.width_bits == width
    assert (decoded.ordering_before, decoded.ordering_after) == (before, after)
    assert decoded.result_semantics == "old_value"


def test_discarded_result_is_explicit():
    decoded = decode_atomic_operation(
        _amo_word(rd=0).to_bytes(4, "little"), xlen_bits=64,
    )
    assert decoded is not None
    assert decoded.result_register is None
    assert decoded.result_semantics == "none"


def test_non_atomic_pcode_shape_cannot_claim_atomicity():
    class Insn:
        addr = 0
        size = 4
        asm_mnem = "add"
        asm_body = ""
        atomic_operation = None
        raw_ops = [SimpleNamespace(opcode=name, inputs=[], output=None)
                   for name in ("LOAD", "INT_ADD", "STORE")]

    _, summary = from_lifted([Insn()])
    assert not summary.has_atomic
    assert summary.atomic_semantics is None
    assert summary.has_return is None


def _atomic_model(*, alignment=8, target_feature=True, funct5=0, width=64, aq=True, rl=True, discard=False, separate_result=False):
    address = SimpleNamespace(space="register", offset=11, size=8, name="a1")
    value = SimpleNamespace(space="register", offset=10, size=8, name="a0")
    from riscv2x86_py.atomic_extrema import EXTREMA_RELATIONS

    result_register = 0 if discard else 12 if separate_result else 10
    encoded = _amo_word(
        funct5=funct5, width=width, aq=aq, rl=rl, rd=result_register,
    ).to_bytes(4, "little")
    decoded = decode_atomic_operation(encoded, xlen_bits=64)
    relation = EXTREMA_RELATIONS.get(decoded.operation_kind, "add_mod_2n")
    class Insn:
        addr = 0
        size = 4
        asm_mnem = "diagnostic-only"
        asm_body = ""
        atomic_operation = decoded
        raw_ops = [
            SimpleNamespace(opcode="LOAD", inputs=[SimpleNamespace(space="const", offset=0, size=8, name=""), address], output=value),
            SimpleNamespace(opcode="INT_ADD", inputs=[value, value], output=value),
            SimpleNamespace(opcode="STORE", inputs=[SimpleNamespace(space="const", offset=0, size=8, name=""), address, value], output=None),
        ]
    if funct5:
        import pypcode
        from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
        from riscv2x86_py.lift import lift

        context = pypcode.Context("RISCV:LE:64:default")
        registers = {("register", context.registers[name].offset, size): name
                     for name in ("a0", "a1", "a2") for size in (4, 8)}
        lifted = lift(encoded, xlen=64, register_name_resolver=PythonRunRegisterNameResolver(registers),
                      require_authoritative_register_names=True)
        assert lifted.ok, lifted.error
        blocks, summary = from_lifted(lifted.insns)
    else:
        blocks, summary = from_lifted([Insn()])
    fragment = AsmFragment(
        rawAsmText="opaque diagnostic text", isVolatile=True, clobbers=["memory", "cc"],
        outputs=[AsmOperand(constraint="+r", exprText="old", isOutput=True)],
        inputs=[AsmOperand(constraint="r", exprText="ptr", isOutput=False)],
    )
    if funct5:
        from .test_native_instance_binding import example
        _, report, _ = example()
        type_facts = report["findings"][0]["fragment"]["outputs"][0]["compilerType"]
        if discard:
            fragment.outputs.clear()
            fragment.inputs.insert(0, AsmOperand(constraint="r", exprText="old", compilerType=type_facts))
        else:
            fragment.outputs[0].compilerType = type_facts
    register_bindings = {"a0": 0, "a1": 1}
    if separate_result:
        fragment.outputs[0].constraint = "=r"
        fragment.inputs.append(AsmOperand(constraint="r", exprText="value", compilerType=type_facts))
        register_bindings = {"a2": 0, "a1": 1, "a0": 2}
    facts = TranslationRuntimeFacts(
        rv_to_operand_index=register_bindings,
        operand_width_bits={index: 64 for index in register_bindings.values()},
        atomic_memory_objects={1: AtomicMemoryObjectRuntimeFact(
            "parameter-object:ptr", "riscv.default-data-address-space", alignment,
            f"uint{width}_t", "authority:test-atomic", decoded.operation_kind, relation, width,
            (f"before:{decoded.ordering_before}", f"after:{decoded.ordering_after}"),
            "effect:atomic-read", "effect:atomic-write",
            "effect:address-space-relation",
        )},
    )
    return build_source_semantic_model(
        fragment=fragment, blocks=blocks, cfg=build_cfg_from_blocks(blocks) if funct5 else CFGResult(ok=True),
        summary=summary,
        xlen=64, runtime_facts=facts,
    )


def test_phase6a_closes_opaque_only_with_complete_atomic_authority():
    model = _atomic_model()
    assert model.atomic.complete
    assert model.atomic.rmw_operation is SourceAtomicRmwOperation.FETCH_ADD
    assert model.atomic.success_ordering is SourceMemoryOrdering.ACQ_REL
    assert model.atomic.result_semantics == "old_value"
    assert model.atomic.memory_object_identity == "parameter-object:ptr"
    assert model.atomic.arithmetic_relation == "add_mod_2n"
    assert model.atomic.wraparound_width_bits == 64
    assert model.operation.complete


def test_unproven_alignment_retains_global_fail_closed():
    model = _atomic_model(alignment=4)
    assert not model.atomic.complete
    assert model.operation.kind.value == "opaque"
    assert model.phase6b_candidate_facts.has_global_fail_closed_state


def test_canonical_atomic_rejects_missing_result_binding():
    with pytest.raises(ValueError):
        CanonicalAtomicOperation(
            "fetch_add", 64, "a1", "a0", None, "old_value",
            "relaxed", "relaxed", "system",
            "riscv.default-data-address-space", True,
        )


def test_matching_rmw_builtin_preserves_acq_rel_contract():
    model = _atomic_model()
    plan = next(item for item in generate_candidate_plans(model)
                if item.plan_id == "c-builtin.atomic-fetch-add")
    environment = TargetEnvironment.fixed_sysv_amd64_gnu_att(
        available_features={"compiler:atomic-builtin"},
        builtin_capabilities={"c_builtin:atomic","c_builtin:compiler_barrier"},
    )
    derived = derive_target_constraints(
        source_model=model, candidate_plan=plan, target_environment=environment,
    )
    assert derived.success and derived.constraints is not None
    contract = derived.constraints.c_builtin_constraint
    assert contract.builtin_identifier == "__atomic_fetch_add"
    assert contract.success_ordering == "acq_rel"
    assert contract.memory_object_identity == "parameter-object:ptr"
    assert contract.arithmetic_relation == "add_mod_2n"
    assert contract.wraparound_width_bits == 64
    semantic_id = plan.metadata["renderer_semantic_contract_id"]
    proof = run_semantic_proof_gate(
        source_model=model, preservation_decision=model.preservation,
        candidate_plan=plan, constraints=derived.constraints,
        target_environment=environment,
        target_semantic_catalog=TargetSemanticCatalog(
            frozenset({plan.kind}), frozenset({semantic_id}), "atomic-test-v1",
        ),
        compiler_capabilities=CompilerCapabilityModel(
            False, False, frozenset({"c_builtin:atomic","c_builtin:compiler_barrier"}),
        ),
        fragment_id="fragment:atomic-rmw",
    )
    assert proof.approved
    facts = proof.l2_effect_proof_facts
    assert facts is not None and facts.complete
    assert [(effect.effect_id, effect.effect_kind) for effect in facts.source_effects] == [
        ("atomic:rmw", "AtomicReadModifyWrite")]
    relation = facts.relations[0].approved_relation()
    assert {"atomicity", "memory_order", "read_modify_write", "result_extension"}.issubset(
        relation.observable_requirements)


def test_x86_stronger_ordering_refinement_is_explicitly_not_approved():
    model = _atomic_model()
    plan = next(item for item in generate_candidate_plans(model)
                if item.kind.value == "x86_atomic")
    derived = derive_target_constraints(
        source_model=model, candidate_plan=plan,
        target_environment=TargetEnvironment.fixed_sysv_amd64_gnu_att(
            available_features={"x86:atomic"},
        ),
    )
    assert not derived.success
    assert derived.details["ordering_policy"] == "exact-only"
    assert derived.details["stronger_ordering_refinement"] == "not-approved"


def test_missing_atomic_builtin_capability_is_rejected():
    model = _atomic_model()
    plan = next(item for item in generate_candidate_plans(model)
                if item.plan_id == "c-builtin.atomic-fetch-add")
    derived = derive_target_constraints(
        source_model=model, candidate_plan=plan,
        target_environment=TargetEnvironment.fixed_sysv_amd64_gnu_att(),
    )
    assert not derived.success
    assert any("capability_unavailable" in item.value
               for item in derived.reason_codes)
