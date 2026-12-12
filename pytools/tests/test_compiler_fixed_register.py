from types import SimpleNamespace

from riscv2x86_py.assemble import materialize_template
from riscv2x86_py.pipeline import _phase7_shell_semantics_blockers
from riscv2x86_py.schema import AsmFragment, _op_from


def _fragment(output_register, input_register="", input_constraint="r"):
    return AsmFragment(
        rawAsmText="mul %0, %0, %1",
        outputs=[_op_from({
            "constraint": "=r" if input_constraint == "0" else "+r",
            "isOutput": True, "compilerFixedRegister": output_register,
        })],
        inputs=[_op_from({
            "constraint": input_constraint, "compilerFixedRegister": input_register,
        })],
    )


def test_fixed_register_is_reserved_before_unconstrained_operands():
    result = materialize_template(_fragment("", "a0"))
    assert result.normalized_asm == "mul x11, x11, x10"
    assert {b.operand_index: b.rv_register for b in result.operand_bindings} == {0: "x11", 1: "x10"}


def test_fixed_register_aliases_only_share_explicit_ties():
    assert materialize_template(_fragment("a4", "x14", "0")).normalized_asm == "mul x14, x14, x14"
    for fragment in (_fragment("a4", "x14"), _fragment("a4", "a5", "0")):
        try:
            materialize_template(fragment)
        except ValueError as error:
            assert "COMPILER_FIXED_REGISTER_CONFLICT" in str(error)
        else:
            raise AssertionError("conflicting source register was accepted")


def test_fixed_register_clobber_conflict_is_rejected():
    fragment = _fragment("a4")
    fragment.clobbers = ["x14"]
    try:
        materialize_template(fragment)
    except ValueError as error:
        assert "COMPILER_FIXED_REGISTER_UNAVAILABLE" in str(error)
    else:
        raise AssertionError("clobbered fixed register was accepted")


def test_fixed_register_still_requires_target_declaration_rewrite():
    finding = SimpleNamespace(fragment=_fragment("a4"))
    translation = SimpleNamespace(kind="x86_inline_asm", replacement="", metadata={})
    assert "COMPILER_FIXED_REGISTER_TARGET_BINDING_REQUIRED" in _phase7_shell_semantics_blockers(
        finding, translation,
    )


def test_frontend_declaration_evidence_survives_report_loading():
    declaration = {
        "scope": "local",
        "spellingFile": "test.c",
        "declarationBegin": 8,
        "declarationEnd": 43,
        "labelBegin": 28,
        "labelEnd": 36,
        "functionAsmCount": 2,
    }
    operand = _op_from({
        "constraint": "r",
        "compilerFixedRegister": "a4",
        "compilerFixedRegisterDeclaration": declaration,
    })
    assert operand.compilerFixedRegister == "a4"
    assert operand.compilerFixedRegisterDeclaration == declaration
    assert _op_from({"constraint": "r"}).compilerFixedRegisterDeclaration == {}


def test_shared_declaration_is_distinguished_from_missing_use_inventory():
    fragment = _fragment("a4")
    finding = SimpleNamespace(fragment=fragment)
    translation = SimpleNamespace(kind="x86_inline_asm", replacement="", metadata={})
    assert "COMPILER_FIXED_REGISTER_ASM_USE_INVENTORY_REQUIRED" in _phase7_shell_semantics_blockers(
        finding, translation,
    )
    fragment.outputs[0].compilerFixedRegisterDeclaration = {
        "scope": "local", "asmUseInventoryComplete": True,
        "currentAsmReferences": 1, "otherAsmReferences": 1,
    }
    blockers = _phase7_shell_semantics_blockers(finding, translation)
    assert "COMPILER_FIXED_REGISTER_SHARED_ASM_DECLARATION" in blockers
    assert "COMPILER_FIXED_REGISTER_ASM_USE_INVENTORY_REQUIRED" not in blockers
