"""Proof-gated regression coverage for the narrow full RISC-V fence route."""

from itertools import permutations
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

import pytest

from riscv2x86_py.candidate_plans import generate_candidate_plans
from riscv2x86_py.cfg import CFGResult
from riscv2x86_py.fence_semantics import (
    READ_FENCE_CONTRACT, READ_FENCE_DOMAIN, WB_FENCE_CONTRACT, WB_FENCE_DOMAIN,
)
from riscv2x86_py.pcode_ir import BarrierInfo, BarrierKind, Block, FenceSet, IRSummary
from riscv2x86_py.phase6c_constraints import TargetEnvironment, derive_target_constraints
from riscv2x86_py.phase6d_common import (
    CompilerCapabilityModel,
    TargetSemanticCatalog,
    run_semantic_proof_gate,
)
from riscv2x86_py.phase6e_selection import ApprovedTargetLoweringPlan, SelectionTier
from riscv2x86_py.phase6f_contract_registry import GPR_INTEGER_RENDERER_CONTRACT_REGISTRY
from riscv2x86_py.phase6f_renderer import (
    Phase6FRenderRequest,
    RendererContext,
    RenderedReplacementKind,
    render_approved_target_lowering,
)
from riscv2x86_py.runtime_facts import TranslationRuntimeFacts
from riscv2x86_py.schema import AsmFragment
from riscv2x86_py.source_model import build_source_semantic_model


_MFENCE_CONTRACT_ID = "x86.gnu-att.mfence.ordinary-rw.v2"


def _summary(*, pred: FenceSet, succ: FenceSet) -> IRSummary:
    return IRSummary(
        is_single_block=True,
        has_branch=False,
        has_call_or_return=False,
        has_memory_barrier=True,
        has_atomic=False,
        reads_regs=set(),
        writes_regs=set(),
        reads_mem=False,
        writes_mem=False,
        barrier_infos=[BarrierInfo(
            kind=BarrierKind.MEMORY_FENCE,
            pred_mask=pred,
            succ_mask=succ,
            semantics_complete=True,
        )],
        has_return=False,
        has_tail_call=False,
        has_indirect_control_flow=False,
        has_timing_source=False,
        has_cache_operation=False,
        has_speculation_control=False,
    )


def _model(*, pred: FenceSet, succ: FenceSet):
    summary = _summary(pred=pred, succ=succ)
    return build_source_semantic_model(
        fragment=AsmFragment(
            rawAsmText="fence rw,rw",
            clobbers=["memory"],
            isVolatile=True,
        ),
        blocks=(Block(addr=0x1000, ops=[], summary=summary),),
        cfg=CFGResult(ok=True),
        summary=summary,
        xlen=64,
        runtime_facts=TranslationRuntimeFacts(
            rv_to_operand_index={},
            operand_width_bits={},
            provenance="phase4-full-fence-test",
        ),
    )


def _environment() -> TargetEnvironment:
    return TargetEnvironment.fixed_sysv_amd64_gnu_att(
        available_features={"x86:gpr_inline_asm", "x86:hardware_fence"},
    )


def test_full_rw_fence_has_proven_mfence_contract_and_compiles() -> None:
    model = _model(pred=FenceSet.R | FenceSet.W, succ=FenceSet.R | FenceSet.W)
    assert model.barrier.complete
    assert model.barrier.hardware_memory_barrier
    assert model.barrier.compiler_barrier
    assert model.barrier.ordering is not None
    assert model.barrier.ordering.value == "rw_rw"
    assert model.barrier.scope is not None and model.barrier.scope.value == "system"

    plan = next(
        candidate for candidate in generate_candidate_plans(model)
        if candidate.metadata.get("renderer_semantic_contract_id") == _MFENCE_CONTRACT_ID
    )
    environment = _environment()
    derived = derive_target_constraints(
        source_model=model,
        candidate_plan=plan,
        target_environment=environment,
    )
    assert derived.success and derived.constraints is not None
    assert derived.constraints.memory_constraint.requires_memory_clobber
    assert derived.constraints.memory_constraint.requires_compiler_barrier
    assert derived.constraints.memory_constraint.requires_hardware_barrier

    proof = run_semantic_proof_gate(
        source_model=model,
        preservation_decision=model.preservation,
        candidate_plan=plan,
        constraints=derived.constraints,
        target_environment=environment,
        target_semantic_catalog=TargetSemanticCatalog(
            supported_plan_kinds=frozenset({plan.kind}),
            semantic_contract_ids=frozenset({_MFENCE_CONTRACT_ID}),
            version="rv64-full-fence-test-v1",
        ),
        compiler_capabilities=CompilerCapabilityModel(
            supports_gnu_inline_asm=True,
            supports_asm_goto=False,
        ),
        fragment_id="fragment:fence",
    )
    assert proof.approved and proof.evidence is not None
    assert proof.l2_effect_proof_facts is not None
    effect_facts = proof.l2_effect_proof_facts
    assert effect_facts.shell_relation.memory_clobber_preserved
    assert effect_facts.shell_relation.operand_modes == ()
    assert effect_facts.shell_relation.constraints == ()
    fence_relation = next(
        item for item in effect_facts.relations
        if item.source_effect_id == "fence:0"
    )
    assert fence_relation.ordering_requirements == (("before:read", "after:write"),)

    approved = ApprovedTargetLoweringPlan(
        plan=plan,
        constraints=derived.constraints,
        proof=proof,
        source_model_id=proof.evidence.source_model_id,
        preservation_decision_id=proof.evidence.preservation_decision_id,
        target_environment_id=proof.evidence.target_environment_id,
        selection_policy_id="phase6e.semantic-fidelity",
        selection_policy_version="1",
        selection_tier=SelectionTier.X86_INLINE_ASM,
    )
    renderer_contract = GPR_INTEGER_RENDERER_CONTRACT_REGISTRY.resolve(approved)
    assert renderer_contract is not None
    rendered = render_approved_target_lowering(Phase6FRenderRequest(
        approved_plan=approved,
        target_environment=environment,
        renderer_context=RendererContext(
            contracts_by_plan_id={plan.plan_id: renderer_contract},
            operand_bindings={},
        ),
    ))
    assert rendered.kind is RenderedReplacementKind.GNU_INLINE_ASM
    assert rendered.emitted_text == '__asm__ volatile ("mfence" :  :  : "memory");'

    compiler = shutil.which("cc")
    if compiler is None:
        return
    source = "void f(void) { " + rendered.emitted_text + " }\n"
    with tempfile.TemporaryDirectory(prefix="riscv2x86-rv64-fence-") as temp_dir:
        path = Path(temp_dir) / "rv64_fence_lowered.c"
        path.write_text(source, encoding="utf-8")
        completed = subprocess.run(
            [compiler, "-c", "-std=gnu11", str(path), "-o", str(path.with_suffix(".o"))],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    assert completed.returncode == 0, completed.stderr


@pytest.mark.parametrize(("pred", "succ", "contract_id", "domain", "edges"), [
    (FenceSet.R, FenceSet.R, READ_FENCE_CONTRACT, READ_FENCE_DOMAIN,
     (("before:read", "after:read"),)),
    (FenceSet.W, FenceSet.W, WB_FENCE_CONTRACT, WB_FENCE_DOMAIN,
     (("before:write", "after:write"),)),
    (FenceSet.R, FenceSet.W, WB_FENCE_CONTRACT, WB_FENCE_DOMAIN,
     (("before:read", "after:write"),)),
    (FenceSet.R, FenceSet.R | FenceSet.W, WB_FENCE_CONTRACT, WB_FENCE_DOMAIN,
     (("before:read", "after:read"), ("before:read", "after:write"))),
    (FenceSet.R | FenceSet.W, FenceSet.W, WB_FENCE_CONTRACT, WB_FENCE_DOMAIN,
     (("before:read", "after:write"), ("before:write", "after:write"))),
])
def test_scoped_fence_requires_domain_and_compiles(pred, succ, contract_id, domain, edges) -> None:
    model = _model(pred=pred, succ=succ)
    assert model.barrier.complete
    assert model.barrier.hardware_memory_barrier
    assert model.barrier.compiler_barrier
    assert model.barrier.ordering is not None
    assert model.barrier.scope is not None and model.barrier.scope.value == "system"

    plan = next(
        candidate for candidate in generate_candidate_plans(model)
        if candidate.metadata.get("renderer_semantic_contract_id") == contract_id
    )
    assert not derive_target_constraints(source_model=model, candidate_plan=plan,
                                         target_environment=_environment()).success
    environment = TargetEnvironment.fixed_sysv_amd64_gnu_att(available_features={domain})
    for before, after in ((FenceSet.W, FenceSet.R),
                          (FenceSet.R | FenceSet.W, FenceSet.R),
                          (FenceSet.W, FenceSet.R | FenceSet.W)):
        write_read = _model(pred=before, succ=after)
        rejected = derive_target_constraints(source_model=write_read, candidate_plan=plan,
                                             target_environment=environment)
        assert not rejected.success
        assert rejected.details["fenceCandidateDisposition"] == "proof-required"
        assert ["W", "R"] in json.loads(rejected.details["uncoveredPairs"])
        assert ["W", "R"] not in json.loads(rejected.details["pairsCoveredByTargetOrderUnderDeployment"])
        without_deployment = derive_target_constraints(
            source_model=write_read, candidate_plan=plan, target_environment=_environment(),
        )
        assert json.loads(without_deployment.details["pairsCoveredByTargetOrderUnderDeployment"]) == []
    if contract_id == WB_FENCE_CONTRACT:
        read_only = TargetEnvironment.fixed_sysv_amd64_gnu_att(available_features={READ_FENCE_DOMAIN})
        assert not derive_target_constraints(source_model=model, candidate_plan=plan,
                                             target_environment=read_only).success
    derived = derive_target_constraints(
        source_model=model,
        candidate_plan=plan,
        target_environment=environment,
    )
    assert derived.success and derived.constraints is not None
    assert derived.constraints.memory_constraint.requires_memory_clobber
    assert derived.constraints.memory_constraint.requires_compiler_barrier
    assert not derived.constraints.memory_constraint.requires_hardware_barrier

    proof = run_semantic_proof_gate(
        source_model=model,
        preservation_decision=model.preservation,
        candidate_plan=plan,
        constraints=derived.constraints,
        target_environment=environment,
        target_semantic_catalog=TargetSemanticCatalog(
            supported_plan_kinds=frozenset({plan.kind}),
            semantic_contract_ids=frozenset({contract_id}),
            version="rv64-full-fence-test-v1",
        ),
        compiler_capabilities=CompilerCapabilityModel(
            supports_gnu_inline_asm=True,
            supports_asm_goto=False,
        ),
        fragment_id="fragment:fence",
    )
    assert proof.approved and proof.evidence is not None
    assert proof.l2_effect_proof_facts is not None
    effect_facts = proof.l2_effect_proof_facts
    assert effect_facts.shell_relation.memory_clobber_preserved
    assert effect_facts.shell_relation.operand_modes == ()
    assert effect_facts.shell_relation.constraints == ()
    fence_relation = next(
        item for item in effect_facts.relations
        if item.source_effect_id == "fence:0"
    )
    assert fence_relation.ordering_requirements == edges

    approved = ApprovedTargetLoweringPlan(
        plan=plan,
        constraints=derived.constraints,
        proof=proof,
        source_model_id=proof.evidence.source_model_id,
        preservation_decision_id=proof.evidence.preservation_decision_id,
        target_environment_id=proof.evidence.target_environment_id,
        selection_policy_id="phase6e.semantic-fidelity",
        selection_policy_version="1",
        selection_tier=SelectionTier.X86_INLINE_ASM,
    )
    renderer_contract = GPR_INTEGER_RENDERER_CONTRACT_REGISTRY.resolve(approved)
    assert renderer_contract is not None
    rendered = render_approved_target_lowering(Phase6FRenderRequest(
        approved_plan=approved,
        target_environment=environment,
        renderer_context=RendererContext(
            contracts_by_plan_id={plan.plan_id: renderer_contract},
            operand_bindings={},
        ),
    ))
    assert rendered.kind is RenderedReplacementKind.GNU_INLINE_ASM
    assert rendered.emitted_text == '__asm__ volatile ("" :  :  : "memory");'

    compiler = shutil.which("cc")
    if compiler is None:
        return
    source = "void f(void) { " + rendered.emitted_text + " }\n"
    with tempfile.TemporaryDirectory(prefix="riscv2x86-rv64-fence-") as temp_dir:
        path = Path(temp_dir) / "rv64_fence_lowered.c"
        path.write_text(source, encoding="utf-8")
        completed = subprocess.run(
            [compiler, "-c", "-std=gnu11", str(path), "-o", str(path.with_suffix(".o"))],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    assert completed.returncode == 0, completed.stderr


@pytest.mark.parametrize(("pred", "succ", "predecessors", "successors"), [
    (FenceSet.R, FenceSet.R, "R", "R"),
    (FenceSet.R, FenceSet.W, "R", "W"),
    (FenceSet.R, FenceSet.R | FenceSet.W, "R", "RW"),
    (FenceSet.W, FenceSet.R, "W", "R"),
    (FenceSet.W, FenceSet.W, "W", "W"),
    (FenceSet.W, FenceSet.R | FenceSet.W, "W", "RW"),
    (FenceSet.R | FenceSet.W, FenceSet.R, "RW", "R"),
    (FenceSet.R | FenceSet.W, FenceSet.W, "RW", "W"),
])
def test_directional_fences_have_source_order_but_require_target_equivalence(
    pred, succ, predecessors, successors,
) -> None:
    from riscv2x86_py.source_model_diagnostics import missing

    model = _model(pred=pred, succ=succ)
    assert model.barrier.complete
    domain = missing(model)["sourceFenceOrdering"]
    assert domain["orderedPairs"] == [
        [a, b] for a in predecessors for b in successors
    ]

    environment = _environment()
    mfence = next(
        candidate for candidate in generate_candidate_plans(model)
        if candidate.metadata.get("renderer_semantic_contract_id") == _MFENCE_CONTRACT_ID
    )
    derived = derive_target_constraints(
        source_model=model,
        candidate_plan=mfence,
        target_environment=environment,
    )
    assert not derived.success
    assert derived.details["reason"] == "directional-fence-target-equivalence-unproven"
    assert derived.details["fenceCandidateDisposition"] == "proof-required"
    assert json.loads(derived.details["requiredPairs"]) == domain["orderedPairs"]
    assert json.loads(derived.details["uncoveredPairs"]) == []
    assert {
        tuple(pair) for pair in json.loads(derived.details["additionalTargetFencePairs"])
    } == {(a, b) for a in "RW" for b in "RW"} - {
        (a, b) for a in predecessors for b in successors
    }


def test_canonical_summary_marks_standalone_full_fence_as_no_control_flow() -> None:
    """The Phase-5 summary must not leave a known fence's CFG facts unknown."""
    from riscv2x86_py.pcode_ir import from_lifted

    class LiftedFence:
        addr = 0x1000
        size = 4
        raw_ops = []
        terminator_kind = None
        has_branch_op = False
        has_call_or_return_op = False
        has_unknown_barrier = False
        has_atomic = False
        atomic_mnemonic = None
        atomic_orderings = set()
        atomic_reads_mem = False
        atomic_writes_mem = False
        semantic_tags = frozenset()
        # This is Phase 5 input only.  Phase 6 consumes the resulting typed
        # BarrierInfo/IRSummary, never either source string.
        asm_mnem = "fence"
        asm_body = "rw,rw"

    _, summary = from_lifted([LiftedFence()])
    assert summary.barrier_info is not None
    assert summary.has_return is False
    assert summary.has_tail_call is False
    assert summary.has_indirect_control_flow is False


def test_canonical_summary_accepts_the_lifter_barrier_intrinsic_carrier() -> None:
    """A decoded fence's CALLOTHER carrier is not a second source operation."""
    from riscv2x86_py.pcode_ir import from_lifted

    class RawBarrierOp:
        opcode = "CALLOTHER"
        inputs = []
        output = None

    class LiftedFence:
        addr = 0x1000
        size = 4
        raw_ops = [RawBarrierOp()]
        terminator_kind = None
        has_branch_op = False
        has_call_or_return_op = False
        has_unknown_barrier = False
        has_atomic = False
        atomic_mnemonic = None
        atomic_orderings = set()
        atomic_reads_mem = False
        atomic_writes_mem = False
        semantic_tags = frozenset()
        asm_mnem = "fence"
        asm_body = "rw,rw"

    _, summary = from_lifted([LiftedFence()])
    assert summary.barrier_info is not None
    assert summary.has_return is False
    assert summary.has_tail_call is False
    assert summary.has_indirect_control_flow is False


def test_canonical_summary_decodes_numeric_fence_masks_from_lifter() -> None:
    """Ghidra-style numeric pred/succ masks remain typed barrier facts.

    RISC-V encodes I/O/R/W in bits 3/2/1/0 respectively, so ``0x3`` is
    exactly ``rw``.  The conversion belongs at the Phase-5 decoder boundary;
    later phases only consume the resulting ``BarrierInfo``.
    """
    from riscv2x86_py.pcode_ir import from_lifted

    class RawBarrierOp:
        opcode = "CALLOTHER"
        inputs = []
        output = None

    class LiftedFence:
        addr = 0x1000
        size = 4
        raw_ops = [RawBarrierOp()]
        terminator_kind = None
        has_branch_op = False
        has_call_or_return_op = False
        has_unknown_barrier = False
        has_atomic = False
        atomic_mnemonic = None
        atomic_orderings = set()
        atomic_reads_mem = False
        atomic_writes_mem = False
        semantic_tags = frozenset()
        asm_mnem = "fence"
        asm_body = "0x3, 0x3"

    _, summary = from_lifted([LiftedFence()])
    barrier = summary.barrier_info
    assert barrier is not None
    assert barrier.kind is BarrierKind.MEMORY_FENCE
    assert barrier.pred_mask == FenceSet.R | FenceSet.W
    assert barrier.succ_mask == FenceSet.R | FenceSet.W
    assert barrier.semantics_complete


def _independent_access_outcomes(threads, ordered_pairs):
    """Enumerate these litmus tests' independent aligned accesses.

    Each event has a fixed address, all writes store one, and neither thread
    reads its own writes. Same-address local ordering, forwarding, and data
    dependencies therefore require no additional rules in these fixtures.
    """
    events = tuple(event for thread in threads for event in thread)
    edges = [
        (before, after) for before, after in threads
        if (before[0], after[0]) in ordered_pairs
    ]
    outcomes = set()
    for order in permutations(events):
        positions = {event: index for index, event in enumerate(order)}
        if any(positions[a] >= positions[b] for a, b in edges):
            continue
        memory = {"x": 0, "y": 0}
        reads = {}
        for kind, address, label in order:
            if kind == "W":
                memory[address] = 1
            else:
                reads[label] = memory[address]
        outcomes.add((reads["r0"], reads["r1"]))
    return outcomes


@pytest.mark.parametrize(("ordering", "threads", "witness"), [
    ("r_r", ((("R", "x", "r0"), ("W", "y", "s0")),
             (("R", "y", "r1"), ("W", "x", "s1"))), (1, 1)),
    ("w_w", ((("R", "x", "r0"), ("W", "y", "s0")),
             (("R", "y", "r1"), ("W", "x", "s1"))), (1, 1)),
    ("rw_r", ((("W", "x", "s0"), ("W", "y", "s1")),
              (("R", "y", "r0"), ("R", "x", "r1"))), (1, 0)),
    ("w_rw", ((("W", "x", "s0"), ("W", "y", "s1")),
              (("R", "y", "r0"), ("R", "x", "r1"))), (1, 0)),
])
def test_directional_fence_local_lowering_can_lose_observable_outcomes(ordering, threads, witness):
    from riscv2x86_py.fence_semantics import RW_PAIRS
    from riscv2x86_py.source_model import SourceFenceOrdering

    before, after = SourceFenceOrdering(ordering).access_sets
    rvwmo_pairs = {(a, b) for a in before for b in after}
    tso_pairs = {("R", "R"), ("R", "W"), ("W", "W")}
    assert witness in _independent_access_outcomes(threads, rvwmo_pairs)
    assert witness not in _independent_access_outcomes(threads, tso_pairs)
    assert witness not in _independent_access_outcomes(threads, set(RW_PAIRS))
