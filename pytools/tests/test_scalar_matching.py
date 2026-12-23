from types import SimpleNamespace as NS
from dataclasses import replace
from hashlib import sha256
import pytest

from riscv2x86_py import local_gpr, source_model as sm, wide_integer_target as target
from .test_scalar_operand_contracts import model


@pytest.mark.parametrize("kind", sorted(target.MATCHED))
def test_matching(kind):
    m = model("INT_MULT")
    for op, constraint in zip(m.shell.all_operands, ("=r", "0", "r")):
        op.constraint = constraint
    m.operands.operands[1].tied_to_source_operand_index = 0
    slots = dict(enumerate(m.operands.operands))
    assert sm._read_slot(slots, 0) == 1
    assert sm._read_slot(slots, 1) is None
    assert sm._read_slot(slots, 2) == 2
    m.value_operation = replace(m.value_operation, kind=sm.SourceValueOperationKind(kind),
                                shift_count_mask=63 if kind in target.VARIABLE else None)
    assert not target.applicability_failures(m)
    assert target.scalar_lemma(kind, 64)
    from riscv2x86_py.candidate_plans import _generate_register_only_candidates
    from riscv2x86_py.production_target_environment import production_target_environment
    plan, = _generate_register_only_candidates(NS(is_shell_neutral=False, target_is_x86=True), m)
    derived = target.derive(m, plan, production_target_environment())
    assert derived.success
    c = derived.constraints
    assert c.operand_constraints[1].tied_to_source_operand_index == 0
    assert not c.operand_constraints[0].early_clobber
    assert target.recipe(NS(plan=plan, constraints=c))[1].input_operand_indexes == (1, 2)
    m.operands.operands[0].early_clobber = True
    assert target.applicability_failures(m)


@pytest.mark.parametrize("bad", ["shared", "global", "stale", "offset", "register", "missing", "type", "valid"])
def test_local_binding(tmp_path, bad):
    path = str(tmp_path / "source.c")
    decl = 'register U x __asm__("a5")=v'
    data = (decl + '; asm(); return y; }').encode()
    start = decl.index('"')
    evidence = dict(scope="local", asmUseInventoryComplete=True, functionAsmCount=1,
                    currentAsmReferences=1, otherAsmReferences=0, spellingFile=path,
                    declarationBegin=0, declarationEnd=len(decl), declarationText=decl,
                    labelBegin=start, labelEnd=start+4)
    operand = dict(exprText="x", constraint="r", compilerFixedRegister="a5",
                   compilerFixedRegisterDeclaration=evidence)
    binding = dict(operandIndex=1, complete=True, declarationIdentity="id", access="input")
    authority = dict(sourceDigest="sha256:"+sha256(data).hexdigest(), targetTriple="riscv64-linux-gnu",
                     authorityIdentity="a", candidate=dict(complete=True, operandBindings=[{}, binding]))
    frag = dict(fileName=path, outputs=[dict(exprText="y")], inputs=[operand],
                compilerFragmentAuthority=authority, beginOffset=len(decl)+2, endOffset=data.index(b" return"))
    dest = dict(index=1, access="input", classes=["general_register"], gnu="r")
    contract = dict(authority="a", target=[{}, dest])
    approval = dict(rendererSemanticContractId=target.CONTRACT, proofStatus="approved",
                    shellSemanticsPreserved=True, architectureSemanticsPreserved=True)
    if bad == "shared":
        evidence["otherAsmReferences"] = 1
    elif bad == "global":
        evidence["scope"] = "global"
    elif bad == "stale":
        data += b" "
    elif bad == "offset":
        evidence["labelBegin"] += 1
    elif bad == "register":
        operand["compilerFixedRegister"] = "a3"
    elif bad == "missing":
        binding["declarationIdentity"] = ""
    elif bad == "type":
        dest["classes"] = ["memory"]
    else:
        edit = local_gpr.mapping(frag, contract, approval, data)
        assert data[edit["begin"]:edit["end"]] == b'__asm__("a5")'
        return
    with pytest.raises(ValueError):
        local_gpr.mapping(frag, contract, approval, data)
