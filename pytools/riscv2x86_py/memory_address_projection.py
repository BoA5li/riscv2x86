"""Compiler-owned address projection for an exact, side-effect-free dereference."""
from .compiler_expression import direct_declaration_carrier
from .compiler_operand_type import compiler_operand_type_from_dict
from .compiler_value_flow import identity


def project_memory_address(candidate,index):
    if candidate.get('schemaVersion')!='riscv2x86.closed-compiler-fragment.v2':
        raise ValueError('ATOMIC_MEMORY_EXPRESSION_CLOSURE_REQUIRED')
    evaluation=candidate['expressionEvaluation'];record=evaluation['bindings'][index]
    joined=evaluation['expressionJoin']['operands'][index]
    raw=candidate['expressionClosureInputs']['fragment']
    gnu=(raw['outputs']+raw['inputs'])[index]
    expression=joined['expression']
    while expression['kind']=='ParenExpr':expression=expression['children'][0]
    if (record['role']!='memory_lvalue' or record['access']!='read_write'
            or expression['kind']!='UnaryOperator' or expression['operation']!='*'):
        raise ValueError('ATOMIC_EXACT_DEREFERENCE_REQUIRED')
    base=direct_declaration_carrier(expression['children'][0])
    pointer=compiler_operand_type_from_dict(gnu.get('compilerAddressType'))
    memory=compiler_operand_type_from_dict(joined['compilerType'])
    if (not base or not pointer.is_pointer or not pointer.pointee_is_integer
            or not pointer.side_effect_free or not pointer.expression_repeatable
            or pointer.qualifiers or pointer.pointee_qualifiers
            or pointer.pointee_type_identity!=memory.type_identity):
        raise ValueError('ATOMIC_ADDRESS_PROJECTION_TYPE_UNPROVEN')
    payload={'schemaVersion':'riscv2x86.memory-address-projection.v1',
        'sourceDigest':evaluation['sourceDigest'],'functionIdentity':evaluation['functionIdentity'],
        'candidateIdentity':evaluation['candidateIdentity'],'operandIndex':index,
        'expressionIdentity':record['expressionIdentity'],'evaluationBindingIdentity':record['bindingIdentity'],
        'addressValueNodeIdentity':record['addressNode']['valueNodeIdentity'],
        'baseDeclarationIdentity':base,'compilerPointerType':gnu['compilerAddressType'],
        'offsetBytes':0,'evaluationCount':1,'projectionKind':'address_of_exact_dereference'}
    return {**payload,'projectionIdentity':identity(payload)}

LOCAL_OBJECT_ORIGIN = "compiler-declared-local-object.v1"
LOCAL_PROJECTION_KIND = "address_of_declared_local"


def declared_local_object_binding(candidate, binding, type_binding, source_digest):
    """Bind an attribute-free automatic object selected by the compiler AST."""
    index = binding["operandIndex"]
    declaration = binding["declarationIdentity"]
    slots = candidate["compilerExpressionFacts"]["slots"]
    slot = slots[index]
    expression = slot["expression"]
    typ = compiler_operand_type_from_dict(type_binding["compilerType"])
    if (not declaration or not slot["complete"] or slot["operandIndex"] != index
            or expression["kind"] != "DeclRefExpr" or expression["valueCategory"] != "lvalue"
            or expression["declarationIdentity"] != declaration
            or expression["sourceDigest"] != source_digest
            or expression["canonicalType"] != typ.canonical_type
            or binding["access"] != "read_write" or not binding["complete"]
            or type_binding["operandIndex"] != index
            or type_binding["valueNodeIdentity"] != binding["valueNodeIdentity"]
            or not typ.is_integer or not typ.modifiable_lvalue or not typ.side_effect_free
            or typ.qualifiers or typ.width_bits not in {32, 64}
            or typ.width_bits != binding["widthBits"]
            or typ.alignment_bytes < typ.width_bits // 8):
        raise ValueError("ATOMIC_DECLARED_LOCAL_OBJECT_UNPROVEN")
    payload = {
        "schemaVersion": "riscv2x86.memory-object-binding.v1",
        "objectIdentity": "declared-local:" + declaration,
        "baseDeclarationIdentity": declaration,
        "objectSizeBytes": typ.width_bits // 8,
        "provenAlignmentBytes": typ.alignment_bytes,
        "aliasDomainIdentity": "declared-local-alias:" + declaration,
        "addressSpaceIdentity": "c.default",
        "volatile": False,
        "bindingOrigin": LOCAL_OBJECT_ORIGIN,
        "producerIdentity": LOCAL_OBJECT_ORIGIN,
        "sourceDigest": source_digest,
    }
    return {**payload, "bindingIdentity": identity(payload)}


def project_declared_local(candidate, binding, type_binding, object_binding, source_digest):
    if declared_local_object_binding(candidate, binding, type_binding, source_digest) != object_binding:
        raise ValueError("ATOMIC_DECLARED_LOCAL_OBJECT_BINDING_MISMATCH")
    index = binding["operandIndex"]
    expression = candidate["compilerExpressionFacts"]["slots"][index]["expression"]
    obj = type_binding["compilerType"]
    # The address view is derived for the already verified RV64 LP64 report.
    pointer = dict(obj, canonicalType=obj["canonicalType"] + " *", widthBits=64,
                   alignmentBytes=8, isPointer=True, isInteger=False, isSigned=False,
                   pointeeType=obj["canonicalType"], pointeeWidthBits=obj["widthBits"],
                   pointeeAlignmentBytes=obj["alignmentBytes"], pointeeIsInteger=True,
                   modifiableLvalue=False, expressionRepeatable=True)
    payload = {
        "schemaVersion": "riscv2x86.memory-address-projection.v1",
        "sourceDigest": source_digest, "functionIdentity": expression["functionIdentity"],
        "candidateIdentity": candidate["candidateIdentity"], "operandIndex": index,
        "expressionIdentity": expression["expressionIdentity"],
        "baseDeclarationIdentity": binding["declarationIdentity"],
        "compilerPointerType": pointer, "offsetBytes": 0, "evaluationCount": 1,
        "projectionKind": LOCAL_PROJECTION_KIND,
        "memoryObjectBindingIdentity": object_binding["bindingIdentity"],
    }
    payload["addressValueNodeIdentity"] = identity(payload)
    return {**payload, "projectionIdentity": identity(payload)}
