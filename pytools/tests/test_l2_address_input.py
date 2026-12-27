"""Exercise export and static replay, with no runtime observations."""
from types import SimpleNamespace as NS
from dataclasses import replace
import pytest
from . import test_l2_static_contract as fixtures
from riscv2x86_py import l2_static_contract as static
from riscv2x86_py.l2_memory_object import memory_proof_facts_from_source_model


def ordinary(kind, i):
    f = fixtures.StaticInterfaceTests()
    f.setUp()
    src, target, renderer = f.models
    v = 1 - i
    load = kind == "load"
    operands = [dict(exprText="ptr" if j == i else "word",
                     constraint="=r" if load and j == v else "r") for j in range(2)]
    f.fragment.update(outputs=operands[:int(load)], inputs=operands[int(load):])
    recipe = renderer.contracts_by_plan_id["plan"].payload
    recipe.output_operand_indexes = list(range(int(load)))
    recipe.input_operand_indexes = list(range(int(load), 2))
    src.operation = NS(kind=NS(value=kind))
    src.memory = NS(access_width_bits=64, value_operand_index=v,
                    value_projection="identity", has_atomic=False)
    for j, op in enumerate(src.operands.operands):
        mode = "output" if load and v == j else "input"
        f.bindings[j]["access"] = mode
        renderer.operand_bindings[j] = operands[j]["exprText"]
        op.kind = NS(value="address" if j == i else "value")
        op.access = NS(value="address" if j == i else mode)
        op.address = NS(address_id="node", byte_offset=0, provenance_known=True) if j == i else None
        dest = target.operand_constraints[j]
        dest.role = NS(value=mode)
        op.tied_to_source_operand_index = dest.tied_to_source_operand_index = None
        op.early_clobber = dest.early_clobber = False
    candidate = f.fragment["compilerFragmentAuthority"]["candidate"]
    candidate.pop("closureIdentity")
    candidate["closureIdentity"] = static.identity(candidate)
    f.fragment["compilerFragmentJoin"]["closureIdentity"] = candidate["closureIdentity"]
    authority = f.fragment["compilerFragmentAuthority"]
    authority.pop("authorityIdentity")
    authority["authorityIdentity"] = static.identity(authority)
    f.shell.operand_modes = [f"{j}:{op.access.value}" for j, op in enumerate(src.operands.operands)]
    f.shell.early_clobbers = f.shell.tied_operands = []
    f.contract = static.export(*f.models, f.approval, NS(**f.fragment))
    facts = memory_proof_facts_from_source_model("frag", src)
    f.approval.update(proofStatus="approved", architectureSemanticsPreserved=True,
                      l2PatternKind="memory_" + kind, l2MemoryProofFacts=facts.to_dict())
    f.approval[static.FIELD] = f.contract
    return f, facts


@pytest.mark.parametrize("kind,index", [("load", 1), ("store", 0), ("store", 1)])
def test_address_input(kind, index):
    f, _ = ordinary(kind, index)
    assert f.replay() == f.contract["contractIdentity"]
    assert f.contract["source"][index]["access"] == "address"


@pytest.mark.parametrize("change", ["missing", "index", "fragment", "incomplete", "node",
                                    "value", "unapproved", "pattern", "target", "expression", "unbound"])
def test_address_rejection(change):
    f, facts = ordinary("store", 0)
    mutations = dict(index=dict(address_operand_index=1, value_operand_index=0),
                     fragment=dict(fragment_id="other"), incomplete=dict(complete=False, unique_object=False),
                     node=dict(decoder_address_node_identity="other"))
    if change in mutations:
        f.approval["l2MemoryProofFacts"] = replace(facts, facts_identity="", **mutations[change]).to_dict()
    elif change == "missing":
        del f.approval["l2MemoryProofFacts"]
    elif change == "unapproved":
        f.approval["proofStatus"] = "unknown"
    elif change == "pattern":
        f.approval["l2PatternKind"] = "memory_load"
    elif change == "target":
        f.contract["target"][0]["access"] = "output"
    elif change == "value":
        f.contract["source"][1]["access"] = "address"
        f.shell.operand_modes[1] = "1:address"
    elif change == "expression":
        f.contract["source"][0]["expression"] = "word"
    else:
        del f.contract["memoryAddressProofIdentity"]
    f.contract.pop("contractIdentity")
    f.contract["contractIdentity"] = static.identity(f.contract)
    with pytest.raises(ValueError, match="memory-address|expression-text-mismatch"):
        f.replay()
