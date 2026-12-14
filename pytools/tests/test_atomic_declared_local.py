import pytest

from riscv2x86_py.memory_address_projection import (
    LOCAL_PROJECTION_KIND, declared_local_object_binding, project_declared_local,
)


@pytest.fixture
def local_evidence():
    typ = {
        "schemaVersion": "riscv2x86.clang-operand-type.v1",
        "canonicalType": "unsigned int", "widthBits": 32, "alignmentBytes": 4,
        "isInteger": True, "isPointer": False, "isSigned": False, "pointeeType": "",
        "pointeeWidthBits": 0, "pointeeAlignmentBytes": 0, "pointeeIsInteger": False,
        "sideEffectFree": True, "modifiableLvalue": True, "qualifiers": "",
        "pointeeQualifiers": "", "expressionRepeatable": True,
    }
    expression = {
        "kind": "DeclRefExpr", "valueCategory": "lvalue", "canonicalType": "unsigned int",
        "declarationIdentity": "decl", "sourceDigest": "source", "functionIdentity": "function",
        "expressionIdentity": "expr",
    }
    candidate = {"candidateIdentity": "candidate", "compilerExpressionFacts": {"slots": [
        {"operandIndex": 0, "complete": True, "expression": expression},
    ]}}
    binding = {"operandIndex": 0, "declarationIdentity": "decl", "widthBits": 32,
               "valueNodeIdentity": "contents", "complete": True, "access": "read_write"}
    type_binding = {"operandIndex": 0, "valueNodeIdentity": "contents", "compilerType": typ}
    return candidate, binding, type_binding


def test_local_projection_distinguishes_address_and_object_width(local_evidence):
    candidate, binding, typed = local_evidence
    obj = declared_local_object_binding(candidate, binding, typed, "source")
    projection = project_declared_local(candidate, binding, typed, obj, "source")
    assert projection["projectionKind"] == LOCAL_PROJECTION_KIND
    assert projection["addressValueNodeIdentity"] != binding["valueNodeIdentity"]
    assert projection["compilerPointerType"]["widthBits"] == 64
    assert projection["compilerPointerType"]["pointeeWidthBits"] == 32
    assert obj["objectSizeBytes"] == obj["provenAlignmentBytes"] == 4


@pytest.mark.parametrize(("key", "value"), [
    ("alignmentBytes", 2), ("qualifiers", "volatile"),
    ("modifiableLvalue", False), ("sideEffectFree", False),
])
def test_local_projection_rejects_unproved_object(local_evidence, key, value):
    candidate, binding, typed = local_evidence
    typed["compilerType"][key] = value
    with pytest.raises(ValueError, match="ATOMIC_DECLARED_LOCAL_OBJECT_UNPROVEN"):
        declared_local_object_binding(candidate, binding, typed, "source")


def test_local_projection_rejects_object_identity_substitution(local_evidence):
    candidate, binding, typed = local_evidence
    obj = declared_local_object_binding(candidate, binding, typed, "source")
    obj["baseDeclarationIdentity"] = "another_object"
    with pytest.raises(ValueError, match="ATOMIC_DECLARED_LOCAL_OBJECT_BINDING_MISMATCH"):
        project_declared_local(candidate, binding, typed, obj, "source")
