import subprocess
from types import SimpleNamespace

import pytest

from riscv2x86_py.candidate_plans import generate_candidate_plans
from riscv2x86_py.cfg import CFGResult
from riscv2x86_py.pcode_ir import from_lifted
from riscv2x86_py.phase6c_constraints import TargetEnvironment, derive_target_constraints
from riscv2x86_py.phase6d_common import CompilerCapabilityModel, TargetSemanticCatalog, run_semantic_proof_gate
from riscv2x86_py.phase6e_selection import ApprovedTargetLoweringPlan, SelectionTier
from riscv2x86_py.phase6f_contract_registry import GPR_INTEGER_RENDERER_CONTRACT_REGISTRY
from riscv2x86_py.phase6f_renderer import Phase6FRenderRequest, RendererContext, render_approved_target_lowering
from riscv2x86_py.runtime_facts import (
    TranslationRuntimeFacts, translation_runtime_facts_to_dict, translation_runtime_facts_from_dict,
)
from riscv2x86_py.schema import AsmFragment, AsmOperand
from riscv2x86_py.source_model import build_source_semantic_model


def node(space, offset, size, name=""):
    return SimpleNamespace(space=space, offset=offset, size=size, name=name)


def op(opcode, output, *inputs):
    return SimpleNamespace(opcode=opcode, output=output, inputs=list(inputs))


def model(outputs, inputs, operations, widths, immediates=None, *, volatile=False):
    registers = {f"a{i}": i for i in (0, 1) if i in widths}
    if 2 in widths and not immediates:
        registers["a2"] = 2
    facts = TranslationRuntimeFacts(
        rv_to_operand_index=registers, operand_width_bits=widths,
        immediate_operands=immediates or {},
    )
    facts = translation_runtime_facts_from_dict(translation_runtime_facts_to_dict(facts))
    ins = SimpleNamespace(addr=0, size=4, asm_mnem="", asm_body="",
                          terminator_kind=None, raw_ops=operations)
    blocks, summary = from_lifted([ins])
    return build_source_semantic_model(
        fragment=AsmFragment(outputs=outputs, inputs=inputs, isVolatile=volatile),
        blocks=blocks, cfg=CFGResult(ok=True), summary=summary, xlen=64, runtime_facts=facts,
    )


def render(source, expressions):
    env = TargetEnvironment.fixed_sysv_amd64_gnu_att(available_features={"x86:gpr_inline_asm"})
    for plan in generate_candidate_plans(source):
        derived = derive_target_constraints(source_model=source, candidate_plan=plan, target_environment=env)
        if not derived.success:
            continue
        proof = run_semantic_proof_gate(
            source_model=source, preservation_decision=source.preservation, candidate_plan=plan,
            constraints=derived.constraints, target_environment=env,
            target_semantic_catalog=TargetSemanticCatalog(
                frozenset({plan.kind}), frozenset({plan.metadata["renderer_semantic_contract_id"]}), "operand-test"),
            compiler_capabilities=CompilerCapabilityModel(True, False),
        )
        assert proof.approved, proof
        approval = ApprovedTargetLoweringPlan(
            plan, derived.constraints, proof, proof.evidence.source_model_id,
            proof.evidence.preservation_decision_id, proof.evidence.target_environment_id,
            "test", "1", SelectionTier.X86_INLINE_ASM,
        )
        renderer = GPR_INTEGER_RENDERER_CONTRACT_REGISTRY.resolve(approval)
        return render_approved_target_lowering(Phase6FRenderRequest(
            approval, env, RendererContext({plan.plan_id: renderer}, expressions),
        )).emitted_text
    pytest.fail("No plan satisfied the target constraints")


def test_compiler_immediate_is_joined_to_decoded_compare_bits(tmp_path):
    result = node("register", 10, 8, "a0")
    left = node("register", 11, 8, "a1")
    right = node("unique", 80, 8)
    boolean = node("unique", 88, 1)
    operations = [
        op("COPY", right, node("const", (1 << 64) - 1, 8)),
        op("INT_LESS", boolean, left, right),
        op("INT_ZEXT", result, boolean),
    ]
    outputs = [AsmOperand(constraint="=r", exprText="out", isOutput=True)]
    inputs = [AsmOperand(constraint="r", exprText="value"), AsmOperand(constraint="i", exprText="-1")]
    source = model(outputs, inputs, operations, {0: 64, 1: 64, 2: 32}, {2: -1})
    assert source.operands.complete
    assert source.value_operation.immediate_value == -1
    rendered = render(source, {0: "out", 1: "value", 2: "-1"})
    assert "cmpq $-1, %1" in rendered
    program = tmp_path / "comparison.c"
    program.write_text("int main(void) { unsigned long value = 0, out; "
                       + rendered + "return out != 1; }")
    executable = tmp_path / "comparison"
    subprocess.run(["cc", "-O2", str(program), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
    mismatched = model(outputs, inputs, operations, {0: 64, 1: 64, 2: 32}, {2: 7})
    assert not mismatched.operands.complete


def test_typed_memory_output_preserves_lvalue_and_width(tmp_path):
    obj = {
        "schemaVersion": "riscv2x86.clang-operand-type.v1",
        "canonicalType": "unsigned char", "widthBits": 8, "alignmentBytes": 1,
        "isInteger": True, "isPointer": False, "isSigned": False,
        "pointeeType": "", "pointeeWidthBits": 0, "pointeeAlignmentBytes": 0,
        "pointeeIsInteger": False, "sideEffectFree": True, "modifiableLvalue": True,
        "qualifiers": "", "pointeeQualifiers": "", "expressionRepeatable": False,
    }
    outputs = [AsmOperand(constraint="=m", exprText="obj[0]", isOutput=True, compilerType=obj)]
    inputs = [AsmOperand(constraint="r", exprText="value")]
    operations = [op("STORE", None, node("const", 0, 8), node("register", 10, 8, "a0"),
                     node("register", 11, 1, "a1"))]
    source = model(outputs, inputs, operations, {0: 8, 1: 64})
    assert source.operands.complete
    rendered = render(source, {0: "obj[0]", 1: "value"})
    assert rendered == (
        '__asm__ ("movb %b1, %0" : "=m"(obj[0]) : "r"(value) : );'
    )
    program = tmp_path / "store.c"
    program.write_text("int main(void) { unsigned char obj[1]; unsigned long value = 0x1234; "
                       + rendered + "return obj[0] != 0x34; }")
    executable = tmp_path / "store"
    subprocess.run(["cc", "-O2", str(program), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)

def test_register_compare_preserves_early_clobber(tmp_path):
    result = node("register", 10, 8, "a0")
    left = node("register", 11, 8, "a1")
    boolean = node("unique", 88, 1)
    source = model(
        [AsmOperand(constraint="=&r", exprText="out", isOutput=True, isEarlyClobber=True)],
        [AsmOperand(constraint="r", exprText="value"), AsmOperand(constraint="r", exprText="limit")],
        [op("INT_LESS", boolean, left, node("register", 12, 8, "a2")),
         op("INT_ZEXT", result, boolean)], {0: 64, 1: 64, 2: 64},
    )
    rendered = render(source, {0: "out", 1: "value", 2: "limit"})
    assert '"=&r"(out)' in rendered
    program = tmp_path / "compare.c"
    program.write_text("int main(void) { unsigned long out, value = 0, limit = ~0ul; "
                       + rendered + "return out != 1; }")
    executable = tmp_path / "compare"
    subprocess.run(["cc", "-O2", str(program), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)


@pytest.mark.parametrize(("opcode", "instruction", "expected"), [
    ("INT_ADD", "addq", 11), ("INT_SUB", "subq", 5),
    ("INT_XOR", "xorq", 11), ("INT_MULT", "imulq", 24),
    ("COPY", "movq", 3), ("NO_EFFECT", "nop", 8),
    ("ADD_LITERAL", "addq", 11),
])
def test_scalar_effects_preserve_gnu_contract(tmp_path, opcode, instruction, expected):
    def operand(constraint, expression, output=False, early=False):
        return AsmOperand(
            constraint=constraint, exprText=expression, isOutput=output, isEarlyClobber=early,
            compilerType={
                "schemaVersion": "riscv2x86.clang-operand-type.v1",
                "canonicalType": "unsigned long", "widthBits": 64, "alignmentBytes": 8,
                "isInteger": True, "isPointer": False, "isSigned": False,
                "pointeeType": "", "pointeeWidthBits": 0, "pointeeAlignmentBytes": 0,
                "pointeeIsInteger": False, "sideEffectFree": True, "modifiableLvalue": output,
                "qualifiers": "", "pointeeQualifiers": "", "expressionRepeatable": True,
            },
        )

    dst = node("register", 10, 8, "a0")
    src = node("register", 11, 8, "a1")
    outputs = [operand("=&r" if opcode == "COPY" else "+r", "out", True, opcode == "COPY")]
    inputs = [operand("r", "value")]
    widths = {0: 64, 1: 64}
    expressions = {0: "out", 1: "value"}
    if opcode == "NO_EFFECT":
        outputs, inputs, widths, expressions = [], [], {}, {}
        tmp = node("unique", 10, 1)
        operations = [op("COPY", tmp, node("const", 0, 1)), op("COPY", tmp, tmp)]
    elif opcode == "COPY":
        operations = [op("COPY", dst, src)]
    elif opcode == "ADD_LITERAL":
        inputs, widths, expressions = [], {0: 64}, {0: "out"}
        tmp = node("unique", 10, 8)
        operations = [op("COPY", tmp, node("const", 3, 8)), op("INT_ADD", dst, dst, tmp)]
    else:
        operations = [op(opcode, dst, dst, src)]
    source = model(outputs, inputs, operations, widths, volatile=True)
    rendered = render(source, expressions)
    assert instruction in rendered
    assert "volatile" in rendered
    if outputs:
        assert f'"{outputs[0].constraint}"(out)' in rendered
    program = tmp_path / "scalar.c"
    program.write_text("int main(void) { unsigned long out = 8, value = 3; "
                       + rendered + f"return out != {expected}; }}")
    exe = tmp_path / "scalar"
    subprocess.run(["cc", "-O2", str(program), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)


def test_read_write_subtraction_rejects_unrepresentable_input_order():
    dst = node("register", 10, 8, "a0")
    src = node("register", 11, 8, "a1")
    source = model(
        [AsmOperand(constraint="+r", exprText="out", isOutput=True)],
        [AsmOperand(constraint="r", exprText="value")],
        [op("INT_SUB", dst, src, dst)], {0: 64, 1: 64},
    )
    assert source.value_operation is None


def test_unbound_architectural_write_is_not_no_effect():
    tmp = node("unique", 10, 8)
    register = node("register", 10, 8, "a0")
    source = model([], [], [op("COPY", tmp, node("const", 0, 8)),
                            op("COPY", register, tmp)], {}, volatile=True)
    assert source.value_operation is None
