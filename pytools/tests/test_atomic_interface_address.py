"""The semantic address is a GNU input only under a validated AMO join."""
import pytest

from riscv2x86_py import l2_static_contract as static
from riscv2x86_py import l2_atomic_authority as proof
from riscv2x86_py.atomic_memory_binding import SCHEMA, identity


@pytest.mark.parametrize("width", [32, 64])
@pytest.mark.parametrize("fault", ["", "memory", "pointer", "expression", "width", "source",
                                   "operation", "missing", "unbound", "wrong-role", "integer", "wrong-pattern"])
def test_atomic_input_requires_exact_join(monkeypatch, width, fault):
    digest, compiler, pointer, memory, expression, evaluation = [
        identity({"item": i}) for i in range(6)]
    bare = dict(schemaVersion=SCHEMA, fragmentId="fragment", sourceDigest=digest,
                compilerAuthorityIdentity=compiler, memoryOperandIndex=0, addressOperandIndex=2,
                memoryExpressionIdentity=expression, evaluationBindingIdentity=evaluation,
                addressValueNodeIdentity=pointer, memoryAddressValueNodeIdentity=memory,
                memoryObjectIdentity="object", offsetBytes=0, widthBits=width,
                access="read_write", relationKind="exact_dereference_of_carrier")
    join = dict(schemaVersion="riscv2x86.atomic-compiler-decoder-join.v2",
                expressionMemoryAccessBindings=[bare])
    key = identity(join)
    link = dict(bare, joinPayload=join, authorityIdentity=key, readEffectIdentity=key+":read",
                writeEffectIdentity=key+":write")
    link["bindingIdentity"] = identity(link)
    atom = dict(authority_identity=key, memory_object_identity="object",
                address_operand_index=2, width_bits=width)
    # Isolate the projection check from the separately tested effect proof.
    monkeypatch.setattr(proof, "validate_atomic_proof_facts", lambda *args: (atom, {}))
    ev = dict(role="memory_lvalue", bindingIdentity=evaluation, expressionIdentity=expression)
    authority = dict(authorityIdentity=compiler, candidate=dict(expressionEvaluation=dict(bindings=[ev])))
    authority["candidate"]["operandCarriers"] = [{}, {}, {"carrierKind": "pointer"}]
    fragment = dict(id="fragment", compilerFragmentAuthority=authority, outputs=[{}])
    bindings = [dict(valueNodeIdentity=memory, access="read_write"), {}, dict(valueNodeIdentity=pointer, access="input")]
    rows = {0:dict(access="read_write", width=width), 2:dict(access="address")}
    contract = dict(atomicAddressBinding=link)
    if fault == "memory":
        bindings[0]["valueNodeIdentity"] = pointer
    elif fault == "pointer":
        bindings[2]["valueNodeIdentity"] = memory
    elif fault == "expression":
        ev["bindingIdentity"] = pointer
    elif fault == "width":
        rows[0]["width"] = 96-width
    elif fault == "source":
        digest = compiler
    elif fault == "operation":
        atom["authority_identity"] = pointer
    elif fault == "missing":
        contract.clear()
    elif fault == "unbound":
        atom["address_operand_index"] = 1
    elif fault == "wrong-role":
        rows[2]["access"] = "read_write"
    elif fault == "integer":
        authority["candidate"]["operandCarriers"][2]["carrierKind"] = "integer"
    pattern = "scalar" if fault == "wrong-pattern" else "atomic"
    args = fragment, contract, {"l2PatternKind": pattern, "l2AtomicProofFacts": {}}, digest, bindings, rows
    if fault:
        with pytest.raises(ValueError):
            static._atomic_input(*args)
    else:
        assert static._atomic_input(*args) == 2
