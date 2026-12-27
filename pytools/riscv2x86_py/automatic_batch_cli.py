"""Zero-configuration translation, L0/L1 evaluation, and L2 planning entry point."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Mapping

from .batch_evaluation_cli import BATCH_CASE_SCHEMA, BATCH_DESCRIPTOR_NAME, run_batch_evaluation
from .l2_dimensions import L2Dimension
from .l2_validator_resolution import (
    L2BindingKind, L2_EXPLICIT_PROVIDER_MANIFEST_SCHEMA, provider_from_dict,
)
from .l3_provider_resolution import provider_from_dict as l3_provider_from_dict
from .compiler_value_flow import (
    COMPILER_FRAGMENT_CANDIDATE_SCHEMA, COMPILER_VALUE_NODE_SCHEMA,
    CompilerDownstreamUse, CompilerOperandBinding, CompilerOperandCarrier,
    CompilerValueNode, identity as value_flow_identity,
)
from .compiler_expression import expression_from_ast, CompilerExpressionError

AUTO_INVENTORY_SCHEMA = "riscv2x86.automatic-corpus-inventory.v1"
EXPLICIT_HARNESS_SCHEMA = "riscv2x86.explicit-harness.v1"
PRIVILEGED_BINDING_SCHEMA = "riscv2x86.privileged-evaluation-binding.v1"
_INTEGER_TYPE = re.compile(
    r"^(?:(?:const|volatile) )*(?:u?int(?:8|16|32|64)_t|unsigned(?: (?:char|short|int|long|long long))?|signed(?: (?:char|short|int|long|long long))?|char|short|int|long|long long)$"
)
_INTEGER_POINTER_TYPE = re.compile(
    r"^(?:(?:const|volatile) )*(?:u?int(?:8|16|32|64)_t|unsigned(?: (?:char|short|int|long|long long))?|signed(?: (?:char|short|int|long|long long))?|char|short|int|long|long long)(?: (?:const|volatile))* \*$"
)


def _digest(path: Path) -> str:
    return "sha256:" + sha256(path.read_bytes()).hexdigest()


def _identity(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + sha256(encoded).hexdigest()


def _sysroot() -> str:
    result = subprocess.run(("riscv64-linux-gnu-gcc", "-print-sysroot"), text=True,
                            capture_output=True, check=False)
    if result.returncode:
        raise ValueError("riscv64-linux-gnu-gcc cannot report a sysroot")
    value = result.stdout.strip()
    return "/usr/riscv64-linux-gnu" if value == "/" and Path("/usr/riscv64-linux-gnu/include").is_dir() else value


def _walk_ast(node: object):
    if not isinstance(node, Mapping):
        return
    yield node
    for child in node.get("inner", []):
        yield from _walk_ast(child)


def _unwrap_expression(node: object) -> Mapping[str, object] | None:
    """Remove only proven carrier-preserving wrappers; retain real conversions."""
    wrappers = {"ImplicitCastExpr", "ParenExpr", "CStyleCastExpr"}
    current = node
    while isinstance(current, Mapping) and current.get("kind") in wrappers:
        children = [item for item in current.get("inner", []) if isinstance(item, Mapping)]
        if len(children) != 1:
            return None
        if current.get("kind") != "ParenExpr":
            if current.get("castKind") not in {"NoOp", "LValueToRValue"}:
                break
            outer_type, inner_type = current.get("type", {}), children[0].get("type", {})
            if not isinstance(outer_type, Mapping) or not isinstance(inner_type, Mapping):
                break
            outer = outer_type.get("desugaredQualType") or outer_type.get("qualType")
            inner = inner_type.get("desugaredQualType") or inner_type.get("qualType")
            if not outer or outer != inner:
                break
        current = children[0]
    return current if isinstance(current, Mapping) else None


def _decl_identity(node: object) -> str:
    # A declaration is not the value of an arbitrary cast of that declaration.
    # Preserve only parentheses and proven type-preserving compiler loads.
    current = _unwrap_expression(node)
    if current is None or current.get("kind") != "DeclRefExpr":
        return ""
    referenced = current.get("referencedDecl")
    if not isinstance(referenced, Mapping):
        return ""
    return str(referenced.get("id") or "")



def _asm_operand_expressions(asm_node):
    """Preserve expression positions; declaration availability is not arity.

    GNU output/input roles still come from the Clang tooling frontend. Unknown
    expression carriers remain explicit incomplete slots, never fake variables.
    """
    for item in asm_node.get("inner", []):
        if not isinstance(item, Mapping):
            continue
        kind = str(item.get("kind", ""))
        if (kind.endswith(("Expr", "Literal")) or
                kind in {"UnaryOperator", "BinaryOperator", "CompoundAssignOperator"}):
            yield item

def _source_range(node: Mapping[str, object]) -> tuple[int, int] | None:
    raw = node.get("range")
    begin = raw.get("begin") if isinstance(raw, Mapping) else None
    end = raw.get("end") if isinstance(raw, Mapping) else None
    left = begin.get("offset") if isinstance(begin, Mapping) else None
    right = end.get("offset") if isinstance(end, Mapping) else None
    token = end.get("tokLen") if isinstance(end, Mapping) else None
    if all(isinstance(item, int) and not isinstance(item, bool)
           for item in (left, right, token)) and token > 0:
        return int(left), int(right) + int(token)
    return None


def _line_column_at_byte_offset(source: bytes, offset: int) -> tuple[int, int] | None:
    """Map Clang's byte offset to a one-based source location."""
    if isinstance(offset, bool) or not isinstance(offset, int) or not 0 <= offset <= len(source):
        return None
    prefix = source[:offset]
    return prefix.count(b"\n") + 1, offset - prefix.rfind(b"\n")


def _integer_type(type_name: str) -> tuple[int, str]:
    value = " ".join(type_name.replace("const", "").replace("volatile", "").split())
    fixed = re.fullmatch(r"u?int(8|16|32|64)_t", value)
    widths = {"char": 8, "signed char": 8, "unsigned char": 8,
        "short": 16, "short int": 16, "signed short": 16, "signed short int": 16,
        "unsigned short": 16, "unsigned short int": 16,
        "int": 32, "signed": 32, "signed int": 32, "unsigned": 32, "unsigned int": 32,
        "long": 64, "long int": 64, "signed long": 64, "signed long int": 64,
        "unsigned long": 64, "unsigned long int": 64,
        "long long": 64, "long long int": 64, "signed long long": 64,
        "signed long long int": 64, "unsigned long long": 64, "unsigned long long int": 64}
    width = int(fixed.group(1)) if fixed else widths.get(value, 0)
    signedness = "unsigned" if value.startswith(("u", "unsigned")) else "signed"
    return width, signedness


def _operand_carrier_type(
    type_name: str, *, pointer_width_bits: int,
) -> tuple[str, int, str, str]:
    """Classify a compiler value carrier without confusing pointer/pointee width."""
    value = " ".join(type_name.split())
    if _INTEGER_POINTER_TYPE.fullmatch(value):
        return "pointer", pointer_width_bits, "unsigned", "c.default"
    width, signedness = _integer_type(value)
    return ("integer", width, signedness, "") if width else ("", 0, "", "")


def _ast_identity(source_digest: str, function_identity: str,
                  node: Mapping[str, object], declaration_identity: str = "") -> str:
    return value_flow_identity({
        "schemaVersion": "riscv2x86.compiler-ast-node-identity.v1",
        "sourceDigest": source_digest, "functionIdentity": function_identity,
        "declarationIdentity": declaration_identity,
        "sourceRange": list(_source_range(node) or (-1, -1)),
        "kind": str(node.get("kind") or ""),
        "type": (str(node.get("type", {}).get("qualType", ""))
                 if isinstance(node.get("type"), Mapping) else ""),
    })


def _walk_ast_with_ancestors(node: object, ancestors=()):
    if not isinstance(node, Mapping):
        return
    yield node, ancestors
    for child in node.get("inner", []):
        yield from _walk_ast_with_ancestors(child, ancestors + (node,))


def _downstream_kind(ancestors: tuple[Mapping[str, object], ...]) -> tuple[str, str]:
    kinds = [str(item.get("kind") or "") for item in ancestors]
    if "ReturnStmt" in kinds:
        expression_kinds = {"BinaryOperator", "UnaryOperator", "ConditionalOperator"}
        return (("c_expression", "pure_integer_expression")
                if expression_kinds.intersection(kinds)
                else ("function_return", "function_return"))
    if any(kind in {"IfStmt", "WhileStmt", "DoStmt", "ForStmt", "SwitchStmt"}
           for kind in kinds):
        return "branch_condition", "control_predicate"
    if "CallExpr" in kinds:
        return "call_argument", "identity"
    assignment = next((item for item in reversed(ancestors)
                       if item.get("kind") in {"BinaryOperator", "CompoundAssignOperator"}
                       and item.get("opcode") == "="), None)
    if assignment is not None:
        children = [item for item in assignment.get("inner", [])
                    if isinstance(item, Mapping)]
        lhs = _unwrap_expression(children[0]) if children else None
        if (isinstance(lhs, Mapping)
                and (lhs.get("kind") == "ArraySubscriptExpr"
                     or (lhs.get("kind") == "UnaryOperator"
                         and lhs.get("opcode") == "*"))):
            return "memory_store", "memory_store"
    if any(kind in {"BinaryOperator", "CompoundAssignOperator"} for kind in kinds):
        return "c_expression", "pure_integer_expression"
    return "escape_unknown", "identity"


def _asm_output_identity(node: Mapping[str, object]) -> str:
    """Return Clang's first authoritative GNU asm output expression identity.

    Clang orders GCCAsmStmt expression children as outputs followed by inputs.
    A missing identity is deliberately treated as unproved rather than guessed.
    """
    children = [item for item in node.get("inner", []) if isinstance(item, Mapping)]
    return _decl_identity(children[0]) if children else ""


def _counter_return_semantics(function: Mapping[str, object]) -> dict[str, str]:
    """Conservatively classify counter-to-return value flow from compiler AST."""
    asm_nodes = [item for item in _walk_ast(function) if item.get("kind") == "GCCAsmStmt"]
    returns = [item for item in _walk_ast(function) if item.get("kind") == "ReturnStmt"]
    outputs = [_asm_output_identity(item) for item in asm_nodes]
    if len(returns) != 1 or not outputs or any(not item for item in outputs):
        return {"counterReturnSemantics": "unproved", "counterRelationOperator": ""}
    return_children = [item for item in returns[0].get("inner", []) if isinstance(item, Mapping)]
    if len(return_children) != 1:
        return {"counterReturnSemantics": "unproved", "counterRelationOperator": ""}
    expression = _unwrap_expression(return_children[0])
    if expression is None:
        return {"counterReturnSemantics": "unproved", "counterRelationOperator": ""}
    if len(outputs) == 1 and _decl_identity(expression) == outputs[0]:
        return {"counterReturnSemantics": "direct", "counterRelationOperator": ""}
    operator = str(expression.get("opcode", ""))
    operands = [item for item in expression.get("inner", []) if isinstance(item, Mapping)]
    operand_ids = [_decl_identity(item) for item in operands]
    if (len(outputs) == 2 and operator in {">", ">=", "<", "<=", "==", "!="}
            and len(operand_ids) == 2 and set(operand_ids) == set(outputs)):
        return {"counterReturnSemantics": "relational", "counterRelationOperator": operator}
    return {"counterReturnSemantics": "unproved", "counterRelationOperator": ""}


def _l2_operand_boundary_facts(
    function: Mapping[str, object], *, source_digest: str = "",
    function_identity: str = "", source_file: str = "",
    source_bytes: bytes = b"", type_resolver=None,
) -> dict[str, object]:
    """Export compiler-AST identities needed for bounded automatic L2-A.

    The report-side GNU constraints are joined later.  Here we only establish
    declaration identities and the direct function-boundary value flow.
    """
    params = [item for item in function.get("inner", [])
              if isinstance(item, Mapping) and item.get("kind") == "ParmVarDecl"]
    asm_nodes = [item for item in _walk_ast(function) if item.get("kind") == "GCCAsmStmt"]
    returns = [item for item in _walk_ast(function) if item.get("kind") == "ReturnStmt"]
    function_identity = function_identity or value_flow_identity({
        "schemaVersion": "riscv2x86.compiler-function-identity.v1",
        "sourceDigest": source_digest, "name": str(function.get("name") or ""),
        "sourceRange": list(_source_range(function) or (-1, -1)),
        "type": (str(function.get("type", {}).get("qualType", ""))
                 if isinstance(function.get("type"), Mapping) else ""),
    })
    declaration_nodes = [item for item in _walk_ast(function)
                         if item.get("kind") in {"ParmVarDecl", "VarDecl"}]
    raw_to_stable: dict[str, str] = {}
    for item in declaration_nodes:
        raw_id = str(item.get("id") or item.get("name") or "")
        item_range = _source_range(item)
        raw_to_stable[raw_id] = (value_flow_identity({
            "schemaVersion": "riscv2x86.compiler-declaration-identity.v1",
            "sourceDigest": source_digest, "functionIdentity": function_identity,
            "kind": str(item.get("kind") or ""),
            "name": str(item.get("name") or ""),
            "type": (str(item.get("type", {}).get("qualType", ""))
                     if isinstance(item.get("type"), Mapping) else ""),
            "sourceRange": list(item_range),
        }) if source_digest and item_range is not None else
            raw_id if not source_digest else "")
    def stable_declaration(raw_id: str) -> str:
        return raw_to_stable.get(raw_id, "")
    declarations = {
        stable_declaration(str(item.get("id") or item.get("name") or "")): {
            "name": str(item.get("name") or ""),
            "type": str(item.get("type", {}).get("qualType", ""))
            if isinstance(item.get("type"), Mapping) else "",
            "canonicalType": str(item.get("type", {}).get("desugaredQualType")
                                 or item.get("type", {}).get("qualType", ""))
            if isinstance(item.get("type"), Mapping) else "",
        }
        for item in declaration_nodes
        if stable_declaration(str(item.get("id") or item.get("name") or ""))
    }
    reference_counts: dict[str, int] = {}
    for item in _walk_ast(function):
        # Count each compiler DeclRefExpr exactly once.  Calling _decl_identity
        # on its wrapping casts/parentheses counted one source reference more
        # than once and made every direct-return scalar authority inconclusive.
        raw_identity = _decl_identity(item) if item.get("kind") == "DeclRefExpr" else ""
        declaration_identity = stable_declaration(raw_identity)
        if declaration_identity:
            reference_counts[declaration_identity] = reference_counts.get(declaration_identity, 0) + 1
    parameter_ids = [stable_declaration(str(item.get("id") or item.get("name") or ""))
                     for item in params]
    memory_bindings: dict[str, object] = {}
    for parameter, declaration_id in zip(params, parameter_ids):
        raw_type = parameter.get("type")
        type_name = (str(raw_type.get("qualType", ""))
                     if isinstance(raw_type, Mapping) else "")
        match = _INTEGER_POINTER_TYPE.fullmatch(type_name)
        if match and declaration_id:
            # This is the automatic harness's declared object, not an address
            # reconstructed from a runtime sample.  The L1/L2 memory runner
            # allocates this exact bounded object for every invocation.
            pointee = type_name.replace("const", "").replace("volatile", "")
            pointee = pointee.replace("*", "").strip()
            fixed = re.fullmatch(r"u?int(8|16|32|64)_t", pointee)
            alignment = int(fixed.group(1)) // 8 if fixed else 8
            object_binding = {
                "schemaVersion": "riscv2x86.memory-object-binding.v1",
                "objectIdentity": "parameter-object:" + declaration_id,
                "baseDeclarationIdentity": declaration_id,
                "objectSizeBytes": 32,
                "provenAlignmentBytes": alignment,
                "aliasDomainIdentity": "parameter-alias-domain:" + declaration_id,
                "addressSpaceIdentity": "c.default",
                "volatile": "volatile" in type_name.split(),
                "bindingOrigin": "automatic-aligned-memory-object-harness-v1",
                "producerIdentity": "automatic-l1-memory-harness.v1",
                "sourceDigest": source_digest,
            }
            object_binding["bindingIdentity"] = value_flow_identity(object_binding)
            memory_bindings[declaration_id] = object_binding
    asm_ids: list[str] = []
    asm_statement_end = -1
    fragment_candidates: list[dict[str, object]] = []
    candidate_by_asm_id: dict[int, str] = {}
    binding_key_by_asm_id: dict[int, dict[str, object]] = {}
    for asm_node in asm_nodes:
        asm_range = _source_range(asm_node) or (-1, -1)
        source_location = _line_column_at_byte_offset(source_bytes, asm_range[0])
        binding_key = {
            "sourceDigest": source_digest,
            "sourceFile": source_file,
            "functionIdentity": function_identity,
            "beginOffset": asm_range[0],
            "endOffset": asm_range[1],
            "beginLine": source_location[0] if source_location else -1,
            "beginColumn": source_location[1] if source_location else -1,
        }
        binding_key_by_asm_id[id(asm_node)] = binding_key
        candidate_by_asm_id[id(asm_node)] = value_flow_identity({
            "schemaVersion": "riscv2x86.compiler-fragment-binding-key.v2",
            **binding_key,
        })
    for asm_index, asm_node in enumerate(asm_nodes):
        operand_children = list(_asm_operand_expressions(asm_node))
        candidate_ids = [stable_declaration(_decl_identity(item))
                         if _decl_identity(item) else "" for item in operand_children]
        slot_records = []
        expression_records = []
        for index, child in enumerate(operand_children):
            try:
                expression = expression_from_ast(child, source_digest=source_digest,
                    function_identity=function_identity,
                    declaration_identity=stable_declaration, source_range=_source_range, type_resolver=type_resolver)
                expression_records.append({"operandIndex": index, "complete": True,
                    "expression": expression, "reasonCode": "", "detail": ""})
            except CompilerExpressionError as exc:
                expression_records.append({"operandIndex": index, "complete": False,
                    "expression": None, "reasonCode": exc.reason_code, "detail": str(exc)})
        expression_facts = {"schemaVersion": "riscv2x86.compiler-expression-slots.v1",
            "sourceDigest": source_digest, "functionIdentity": function_identity,
            "candidateIdentity": candidate_by_asm_id[id(asm_node)],
            "slots": expression_records,
            "complete": all(x["complete"] for x in expression_records)}
        expression_facts["factsIdentity"] = value_flow_identity(expression_facts)
        source_range = asm_node.get("range")
        begin = source_range.get("begin") if isinstance(source_range, Mapping) else None
        end = source_range.get("end") if isinstance(source_range, Mapping) else None
        begin_offset = begin.get("offset") if isinstance(begin, Mapping) else None
        end_offset = end.get("offset") if isinstance(end, Mapping) else None
        token_length = end.get("tokLen") if isinstance(end, Mapping) else None
        range_complete = all(isinstance(item, int) and not isinstance(item, bool)
                             for item in (begin_offset, end_offset, token_length))
        binding_key = binding_key_by_asm_id[id(asm_node)]
        candidate_identity = candidate_by_asm_id[id(asm_node)]
        output_constraints = asm_node.get("outputConstraints")
        input_constraints = asm_node.get("inputConstraints")
        output_count = (len(output_constraints) if isinstance(output_constraints, list)
                        else asm_node.get("numOutputs"))
        if isinstance(output_count, bool) or not isinstance(output_count, int):
            output_count = -1
        # A "+..." constraint is one read-write output operand, not a
        # second explicit input.  Prefer compiler-exported input metadata, but
        # older JSON AST producers may omit it.  In that case the compiler's
        # ordered operand-expression sequence and authoritative output
        # partition determine the remaining explicit input count.  An
        # impossible partition stays unknown and therefore fail-closed.
        if isinstance(input_constraints, list):
            input_count = len(input_constraints)
            input_count_authority = "clang-input-constraints"
        else:
            raw_input_count = asm_node.get("numInputs")
            if (isinstance(raw_input_count, int)
                    and not isinstance(raw_input_count, bool)
                    and raw_input_count >= 0):
                input_count = raw_input_count
                input_count_authority = "clang-num-inputs"
            elif 0 <= output_count <= len(candidate_ids):
                input_count = len(candidate_ids) - output_count
                input_count_authority = (
                    "clang-operand-sequence-minus-output-partition")
            else:
                input_count = -1
                input_count_authority = ""
        operand_bindings = []
        operand_carriers = []
        value_nodes = []
        for operand_index, (child, declaration_id) in enumerate(zip(
                operand_children, candidate_ids)):
            declaration = declarations.get(declaration_id)
            type_name = str(declaration.get("canonicalType") or "") \
                if isinstance(declaration, Mapping) else ""
            if type_resolver is not None:
                type_name = type_resolver(type_name)
            carrier_kind, width, signedness, address_space = (
                _operand_carrier_type(type_name, pointer_width_bits=64))
            constraint = (str(output_constraints[operand_index])
                          if isinstance(output_constraints, list)
                          and operand_index < len(output_constraints) else "")
            access = ("read_write" if 0 <= operand_index < output_count
                      and constraint.startswith("+") else
                      "output" if 0 <= operand_index < output_count else "input")
            ast_id = _ast_identity(source_digest, function_identity, child,
                                   declaration_id)
            type_id = value_flow_identity({"type": type_name, "widthBits": width,
                                           "signedness": signedness})
            node_id = value_flow_identity({
                "schemaVersion": COMPILER_VALUE_NODE_SCHEMA,
                "declarationIdentity": declaration_id,
                "definingAstNodeIdentity": ast_id,
                "definingFragmentId": candidate_identity,
                "typeIdentity": type_id, "widthBits": width,
                "signedness": signedness,
            })
            try:
                expression_slot = expression_records[operand_index]
                if expression_slot['complete']:
                    from .compiler_expression import direct_declaration_carrier
                    expression = expression_slot['expression']
                    if (direct_declaration_carrier(expression) != declaration_id
                            or _operand_carrier_type(expression['canonicalType'],
                                pointer_width_bits=64) !=
                                (carrier_kind, width, signedness, address_space)):
                        raise ValueError('COMPILER_OPERAND_DECLARATION_TYPE_MISMATCH')
                value_node = CompilerValueNode(
                    node_id, declaration_id, ast_id, candidate_identity,
                    type_id, width, signedness, True)
                carrier = CompilerOperandCarrier(
                    operand_index, declaration_id, node_id, carrier_kind,
                    width, signedness, address_space, True)
                binding = (CompilerOperandBinding(
                    operand_index, declaration_id, node_id, access,
                    width, signedness, True)
                    if output_count >= 0 else None)
            except ValueError as exc:
                slot_records.append({"operandIndex": operand_index,
                    "expressionKind": str(child.get("kind", "")),
                    "expressionIdentity": ast_id, "declarationIdentity": declaration_id,
                    "sourceRange": list(_source_range(child) or (-1, -1)),
                    "complete": False,
                    "reasonCode": "COMPILER_OPERAND_EXPRESSION_AUTHORITY_INCOMPLETE",
                    "detail": str(exc)})
                continue
            slot_records.append({"operandIndex": operand_index,
                "expressionKind": str(child.get("kind", "")),
                "expressionIdentity": ast_id, "declarationIdentity": declaration_id,
                "sourceRange": list(_source_range(child) or (-1, -1)),
                "complete": True, "reasonCode": "", "detail": ""})
            value_nodes.append(value_node.to_dict())
            operand_carriers.append(carrier.to_dict())
            if binding is not None:
                operand_bindings.append(binding.to_dict())
        downstream_uses = []
        carrier_nodes = {
            node["declarationIdentity"]: node["nodeIdentity"]
            for node in value_nodes
        }
        classified_output_nodes = {
            carrier["declarationIdentity"]: carrier["valueNodeIdentity"]
            for carrier, binding in zip(operand_carriers, operand_bindings)
            if binding["access"] in {"output", "read_write"}
        }
        for ref, ancestors in _walk_ast_with_ancestors(function):
            declaration_id = (stable_declaration(_decl_identity(ref))
                              if ref.get("kind") == "DeclRefExpr" else "")
            if declaration_id not in carrier_nodes or asm_node in ancestors:
                continue
            ref_range = _source_range(ref)
            if ref_range is None:
                kind, relation, consumer = "escape_unknown", "identity", ""
            elif (range_complete
                  and ref_range[0] <= int(end_offset) + int(token_length)):
                continue
            else:
                containing_asm = next((item for item in reversed(ancestors)
                                       if item.get("kind") == "GCCAsmStmt"), None)
                if containing_asm is not None:
                    kind, relation = "subsequent_asm_input", "fragment_operand"
                    consumer = candidate_by_asm_id.get(id(containing_asm), "")
                else:
                    kind, relation = _downstream_kind(ancestors)
                    consumer = ""
            use_id = _ast_identity(source_digest, function_identity, ref,
                                   declaration_id)
            sink = value_flow_identity({"schemaVersion": "riscv2x86.observation-sink.v1",
                                        "useNodeIdentity": use_id,
                                        "useKind": kind,
                                        "consumerFragmentIdentity": consumer})
            complete_use = kind not in {"call_argument", "escape_unknown", "memory_store"}
            try:
                downstream_uses.append(CompilerDownstreamUse(
                    carrier_nodes[declaration_id], use_id, kind, consumer,
                    sink if complete_use else "", relation, complete_use).to_dict())
            except ValueError:
                pass
        used_outputs = {item["valueNodeIdentity"] for item in downstream_uses}
        for declaration_id, node_id in classified_output_nodes.items():
            if node_id in used_outputs:
                continue
            use_id = value_flow_identity({
                "schemaVersion": "riscv2x86.compiler-dead-output.v1",
                "candidateIdentity": candidate_identity,
                "declarationIdentity": declaration_id,
                "valueNodeIdentity": node_id,
            })
            downstream_uses.append(CompilerDownstreamUse(
                node_id, use_id, "discarded", "", "", "discarded", True,
            ).to_dict())
        candidate_reasons: set[str] = set()
        classification_reasons: set[str] = set()
        if not source_digest or not source_file:
            candidate_reasons.add("L2_FRAGMENT_SOURCE_IDENTITY_MISSING")
        if (not range_complete or binding_key["beginLine"] <= 0
                or binding_key["beginColumn"] <= 0):
            candidate_reasons.add("L2_FRAGMENT_SOURCE_RANGE_INCOMPLETE")
        if output_count < 0 or input_count < 0:
            classification_reasons.add(
                "L2_FRAGMENT_OPERAND_CLASSIFICATION_DEFERRED")
        elif len(candidate_ids) != output_count + input_count:
            classification_reasons.add("L2_FRAGMENT_OPERAND_ARITY_MISMATCH")
        if any(not item for item in candidate_ids):
            candidate_reasons.add("L2_FRAGMENT_DECLARATION_IDENTITY_MISSING")
        if len(operand_carriers) != len(candidate_ids):
            candidate_reasons.add("L2_FRAGMENT_VALUE_NODE_MISSING")
        candidate_complete = not candidate_reasons
        classification_complete = not classification_reasons
        fragment_candidates.append({
            "schemaVersion": COMPILER_FRAGMENT_CANDIDATE_SCHEMA,
            "asmIndex": asm_index,
            "fragmentBindingKey": binding_key,
            "candidateIdentity": candidate_identity,
            "asmOperandDeclarationIds": candidate_ids,
            "valueNodes": value_nodes,
            "operandCarriers": operand_carriers,
            "operandBindings": operand_bindings,
            "compilerStructureComplete": candidate_complete,
            "operandClassificationComplete": classification_complete,
            "downstreamUseEnumerationComplete": True,
            "operandSlotFacts": {
                "schemaVersion": "riscv2x86.compiler-operand-slots.v1",
                "slots": slot_records, "expressionSlotCount": len(operand_children),
                "complete": all(item["complete"] for item in slot_records),
            },
            "compilerExpressionFacts": expression_facts,
            "operandCountAuthority": {
                "outputCount": output_count,
                "inputCount": input_count,
                "inputCountAuthority": input_count_authority,
            },
            "downstreamUses": downstream_uses,
            "complete": candidate_complete,
            "reasonCodes": sorted(candidate_reasons),
            "classificationReasonCodes": sorted(classification_reasons),
        })
    if len(asm_nodes) == 1:
        # The legacy path must not compact unresolved expression slots either.
        asm_ids = [stable_declaration(_decl_identity(item))
                   if _decl_identity(item) else ""
                   for item in _asm_operand_expressions(asm_nodes[0])]
        source_range = asm_nodes[0].get("range")
        end = source_range.get("end") if isinstance(source_range, Mapping) else None
        if isinstance(end, Mapping):
            offset, token_length = end.get("offset"), end.get("tokLen")
            if (isinstance(offset, int) and not isinstance(offset, bool)
                    and isinstance(token_length, int) and not isinstance(token_length, bool)
                    and token_length > 0):
                asm_statement_end = offset + token_length
    return_id = ""
    if len(returns) == 1:
        children = [item for item in returns[0].get("inner", []) if isinstance(item, Mapping)]
        if len(children) == 1:
            return_id = stable_declaration(_decl_identity(children[0]))
    function_type = (function.get("type", {}).get("qualType", "")
                     if isinstance(function.get("type"), Mapping) else "")
    returns_void = str(function_type).split(" (", 1)[0].strip() == "void"
    # Keep the legacy carrier identity strict. Numeric conversions have their
    # own typed expression authority and are never aliases of a declaration.
    return_binding = None
    return_binding_reason = "COMPILER_RETURN_EXPRESSION_REQUIRED"
    if len(returns) == 1 and type_resolver is not None:
        from .compiler_return_binding import export as export_return_binding
        try:
            return_binding = export_return_binding(returns[0], source_digest=source_digest,
                function_identity=function_identity, declaration_identity=stable_declaration,
                source_range=_source_range, result_type=str(function_type).split(" (", 1)[0].strip(),
                type_resolver=type_resolver)
        except ValueError as exc:
            return_binding_reason = getattr(exc, 'reason_code', str(exc))
    complete = bool(
        len(asm_nodes) == 1 and asm_ids and all(asm_ids)
        and (return_id or returns_void)
        and all(parameter_ids) and all(item in declarations for item in asm_ids)
        and (returns_void or return_id in declarations)
    )
    from .l2_dependency_observer import compiler_observer_boundary
    observer_boundary = compiler_observer_boundary(
        function, asm_nodes, source=source_bytes, source_digest=source_digest,
        function_identity=function_identity, candidate_ids=candidate_by_asm_id,
        source_range=_source_range, walk=_walk_ast)
    from .l2_local_observation import compiler_boundary as local_boundary
    local = local_boundary(function, asm_nodes, source=source_bytes, source_digest=source_digest,
        function_identity=function_identity, candidate_ids=candidate_by_asm_id,
        source_range=_source_range, walk=_walk_ast, declaration_identity=stable_declaration)
    return {
        'localObserverBoundary': local,
        "scalarObserverBoundary": observer_boundary,
        "schemaVersion": "riscv2x86.compiler-operand-boundary.v2",
        "complete": complete,
        "parameterDeclarationIds": parameter_ids,
        "asmOperandDeclarationIds": asm_ids,
        "asmOperandValueNodeIdentities": (
            [str(item.get("valueNodeIdentity") or "")
             for item in fragment_candidates[0].get("operandCarriers", [])]
            if len(fragment_candidates) == 1 else []),
        "returnDeclarationId": return_id,
        **({"compilerReturnBinding": return_binding} if return_binding is not None else
           {"compilerReturnBindingReasonCode": return_binding_reason}),
        "declarations": declarations,
        "declarationReferenceCounts": reference_counts,
        "asmStatementEndOffset": asm_statement_end,
        "memoryObjectBindings": memory_bindings,
        "plainLocalDeclarationIds": [
            stable_declaration(str(item.get("id") or ""))
            for item in declaration_nodes
            if item.get("kind") == "VarDecl" and not item.get("storageClass")
            and not item.get("tls") and not item.get("isNRVOVariable")
            and not any(child.get("kind", "").endswith("Attr") for child in item.get("inner", ()))
            and stable_declaration(str(item.get("id") or ""))
        ],
        "fragmentCandidates": fragment_candidates,
    }


def _compiler_type_alias_resolver(root):
    aliases={};ambiguous=set()
    for declaration in _walk_ast(root):
        if declaration.get('kind') not in {'TypedefDecl','TypeAliasDecl'}:continue
        alias=declaration.get('name');typ=declaration.get('type',{})
        underlying=typ.get('desugaredQualType') or typ.get('qualType')
        if not alias or not underlying:continue
        if alias in aliases and aliases[alias]!=underlying:ambiguous.add(alias)
        aliases[alias]=underlying
    # A tag name is not a typedef reference, even when both use the same
    # spelling (for example, typedef struct stream stream).
    tokens = re.compile(
        r'\b(?:struct|union|class|enum(?:\s+(?:class|struct))?)\s+'
        r'[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*|\b([A-Za-z_]\w*)\b'
    )
    resolved_aliases = {}

    def resolve(text, active):
        def replace(match):
            alias = match[1]
            if alias is None or alias in ambiguous or alias not in aliases or aliases[alias] == alias:
                return match[0]
            if alias in active:
                raise ValueError('COMPILER_TYPE_ALIAS_CYCLE')
            if alias not in resolved_aliases:
                resolved_aliases[alias] = resolve(aliases[alias], active | {alias})
            return resolved_aliases[alias]
        return tokens.sub(replace, text)

    def resolve_compiler_type(text):
        return resolve(text, set())
    return resolve_compiler_type


def inspect_entry_points(source: Path, clang: str = "clang", *, target_isa: str = "riscv64", project_contract: dict | None = None, inspection_flags: tuple[str, ...] | None = None,
                         translation_only: bool = False) -> tuple[bool, tuple[dict[str, object], ...]]:
    """Use the compiler AST, never textual `main`/signature guessing."""
    if project_contract is None:
        from .project_validation_operation import active
        project_contract=active()
    if target_isa not in {'riscv64','x86_64'}:
        raise ValueError('entry-point target ISA is unsupported')
    project_dependency_identity = None
    if project_contract is not None:
        from .project_build_contract import validate as validate_project, normalize_paths
        from .compiler_call_dependencies import acquire
        validate_project(project_contract, source=source if target_isa=='riscv64' else None)
        clang = project_contract['inspectionCompiler']
        if target_isa=='riscv64':
            context=project_contract['sourceContext']
            compile_args=context['inspectionArguments']; cwd=context['workingDirectory']
        else:
            profile=project_contract['targetProfile']
            compile_args=normalize_paths(profile['inspectionArguments'],profile['workingDirectory']);cwd=profile['workingDirectory']
        acquisition=acquire(source,clang=clang,target=target_isa,compile_args=compile_args,
                            working_directory=cwd,include_ast=True)
        root=acquisition['ast']
        project_dependency_identity=acquisition['dependencyManifest']['dependencyIdentity']
    else:
        if inspection_flags is None:
            target_flags = (("--target=riscv64-linux-gnu", "--sysroot=" + _sysroot(),
                             "-march=rv64gc", "-mabi=lp64d") if target_isa == "riscv64"
                            else ("--target=x86_64-linux-gnu",))
            inspection_flags = (*target_flags, "-std=gnu11")
        flags = inspection_flags
        command = (clang, *flags, "-fsyntax-only",
                   "-Xclang", "-ast-dump=json", str(source))
        from .rvc_interface import analysis_view
        with analysis_view(source, target_isa == 'riscv64') as (extra, _):
            result = subprocess.run((*command, *extra), text=True, capture_output=True, check=False)
        if result.returncode:
            raise ValueError("entry-point AST inspection failed: " + result.stderr.strip())
        root = json.loads(result.stdout)
    result = entry_points_from_ast(root, source, project_contract=project_contract,
                                   project_dependency_identity=project_dependency_identity,
                                   translation_only=translation_only)
    if project_contract is not None:
        from .project_build_contract import validate as validate_project
        validate_project(project_contract)
        from .compiler_call_dependencies import validate as validate_dependencies
        validate_dependencies(acquisition['dependencyManifest'])
    return result


def entry_points_from_ast(root, source, *, project_contract=None,
                          project_dependency_identity=None, owning_nodes=None, source_bytes=None,
                          translation_only=False):
    """Shared ORIGINAL compiler-fact exporter over an already acquired AST.

    Native callers supply exact physical asm owners, including unsupported
    harness signatures. Such records describe facts, never harness admission.
    """
    source = Path(source)
    source_bytes = source.read_bytes() if source_bytes is None else source_bytes
    if not isinstance(source_bytes, bytes):
        raise ValueError('COMPILER_SOURCE_BYTES_REQUIRED')
    functions = []
    resolve_compiler_type=_compiler_type_alias_resolver(root)
    has_main = False
    for node in (_walk_ast(root) if owning_nodes is None else owning_nodes):
        if node.get("kind") != "FunctionDecl" or not any(
                isinstance(child, Mapping) and child.get("kind") == "CompoundStmt"
                for child in node.get("inner", [])):
            continue
        location = node.get("loc", {})
        file_name = location.get("file", "") if isinstance(location, Mapping) else ""
        if owning_nodes is None and isinstance(location, Mapping) and location.get("includedFrom"):
            continue
        if owning_nodes is None and file_name and Path(str(file_name)).resolve() != source.resolve():
            continue
        name = node.get("name")
        if name == "main":
            has_main = True
            if owning_nodes is None and not translation_only:
                continue
        if not isinstance(name, str) or (owning_nodes is None and not translation_only and node.get("storageClass") == "static"):
            continue
        qualified = node.get("type", {}).get("qualType", "") if isinstance(node.get("type"), Mapping) else ""
        return_type = str(qualified).split(" (", 1)[0]
        params = [child for child in node.get("inner", [])
                  if isinstance(child, Mapping) and child.get("kind") == "ParmVarDecl"]
        param_types = [str(child.get("type", {}).get("qualType", "")) for child in params]
        source_digest = "sha256:" + sha256(source_bytes).hexdigest()
        function_identity = value_flow_identity({
            "schemaVersion": "riscv2x86.compiler-function-identity.v1",
            "sourceDigest": source_digest, "name": name,
            "sourceRange": list(_source_range(node) or (-1, -1)),
            "type": qualified,
            **({'projectBuildContractIdentity':project_contract['contractIdentity'],
                'compilerDependencyIdentity':project_dependency_identity} if project_contract is not None else {}),
        })
        from .compiler_time_scope import time_return_scope
        time_scope=time_return_scope(node,source_digest=source_digest,
            function_identity=function_identity,source_range=_source_range,type_resolver=resolve_compiler_type)
        if time_scope is not None:
            return_type = time_scope['returnType']
            param_types = list(time_scope['parameterTypes'])
        safe_scalar = (
            return_type != "void"
            and _INTEGER_TYPE.fullmatch(return_type)
            and len(params) <= 4
            and all(_INTEGER_TYPE.fullmatch(item) for item in param_types)
        )
        pointer_parameters = [
            index for index, item in enumerate(param_types)
            if _INTEGER_POINTER_TYPE.fullmatch(item)
        ]
        from .register_call_abi import MAX_ATOMIC_PARAMETERS
        safe_memory_object = (
            len(params) <= MAX_ATOMIC_PARAMETERS
            and (len(params) <= 4 or len(pointer_parameters) == 1)
            and len(pointer_parameters) >= 1
            and (return_type == "void" or _INTEGER_TYPE.fullmatch(return_type))
            and all(
                _INTEGER_TYPE.fullmatch(item) or _INTEGER_POINTER_TYPE.fullmatch(item)
                for item in param_types
            )
        )
        safe_void_call = return_type == "void" and not params
        if translation_only or owning_nodes is not None or safe_scalar or safe_memory_object or safe_void_call:
            function = {"compilerHarnessSignatureSupported": bool(safe_scalar or safe_memory_object or safe_void_call),
                        "name": name,
                        "functionId": function_identity,
                        "sourceDigest": source_digest,
                        "sourceFile": str(source.resolve()),
                        "arity": len(params),
                        "returnType": return_type, "parameterTypes": param_types,
                        "pointerParameters": pointer_parameters}
            if owning_nodes is not None:
                function['nativeCompilerDeclarationId'] = node.get('id')
            if project_contract is not None:
                function['projectBuildContractIdentity']=project_contract['contractIdentity']
                function['compilerDependencyIdentity']=project_dependency_identity
            from .compiler_instruction_sync_scope import instruction_sync_scope
            sync_scope=instruction_sync_scope(node,source_digest=source_digest,
                function_identity=function_identity,source_range=_source_range)
            if sync_scope is not None:function['compilerInstructionSyncScope']=sync_scope
            if time_scope is not None:function['compilerTimeReturnScope']=time_scope
            function.update(_counter_return_semantics(node))
            from .compiler_continuation_sites import continuation_sites
            site_facts = continuation_sites(node, source_digest=source_digest,
                function_identity=function_identity,source_range=_source_range,
                asm_operands=_asm_operand_expressions,declaration_id=_decl_identity)
            if site_facts is not None:
                function['compilerContinuationSites'] = site_facts
            from .compiler_continuation_sites import atomic_function_scope
            atomic_scope = atomic_function_scope(node, source_digest=source_digest,
                function_identity=function_identity,source_range=_source_range,
                type_resolver=resolve_compiler_type)
            if atomic_scope is not None:
                function['compilerAtomicFunctionScope'] = atomic_scope
            from .compiler_continuation_sites import memory_store_function_scope
            store_scope=memory_store_function_scope(node,source_digest=source_digest,
                function_identity=function_identity,source_range=_source_range,pointer_parameter_indexes=pointer_parameters)
            if store_scope is not None:function['compilerStoreFunctionScope']=store_scope
            function["l2OperandBoundary"] = _l2_operand_boundary_facts(
                node, source_digest=source_digest,
                function_identity=function_identity,
                source_file=str(source.resolve()),
                source_bytes=source_bytes,type_resolver=resolve_compiler_type)
            from .compiler_integer_signature import export as integer_signature
            from .l2_execution_requirements import export_signature
            function['compilerExecutionSignature'] = export_signature(
                function, node, resolve_compiler_type)
            call=integer_signature(function,param_types,return_type,resolve_compiler_type)
            if call is not None:function['compilerIntegerCallSignature']=call
            from .compiler_memory_signature import export as memory_signature
            memory_call=memory_signature(function,param_types,return_type,resolve_compiler_type)
            if memory_call is not None:function['compilerMemoryCallSignature']=memory_call
            from .compiler_local_rmw import scope as local_rmw_scope
            local_rmw = local_rmw_scope(node, function, resolve_compiler_type, _source_range,
                                        _asm_operand_expressions, _decl_identity)
            if local_rmw is not None:
                function['compilerLocalRmwScope'] = local_rmw
            from .l3_control_binding import region as control_region
            control=control_region(node,function,_source_range,_asm_operand_expressions,
                                   _decl_identity,resolve_compiler_type)
            if control is not None:function['compilerControlRegion']=control
            from .compiler_program_regions import export as program_regions
            regions=program_regions(node,source_digest=source_digest,function_identity=function_identity,source_range=_source_range)
            if regions is not None:function['compilerProgramRegions']=regions
            from .compiler_joint_scope import export as joint_scope
            joint=joint_scope(node,source_digest=source_digest,function_identity=function_identity,source_range=_source_range,resolve=resolve_compiler_type)
            if joint is not None:function['compilerJointScope']=joint
            functions.append(function)
    if owning_nodes is None and not translation_only and not has_main and not functions:
        raise ValueError("no main and no safe externally visible scalar-integer function for L1 harness")
    return has_main, tuple(sorted(functions, key=lambda item: str(item["name"])))


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _explicit_harness(
    source: Path, source_root: Path, harness_root: Path | None,
) -> dict[str, str] | None:
    """Resolve one strict, content-bound common harness sidecar."""
    relative = source.relative_to(source_root)
    candidates = [source.with_suffix(".harness.json")]
    if harness_root is not None:
        candidates.insert(0, harness_root / relative.with_suffix(".harness.json"))
    manifests = [item.resolve() for item in candidates if item.is_file()]
    if len(manifests) > 1:
        raise ValueError("more than one explicit harness manifest applies to " + relative.as_posix())
    if not manifests:
        return None
    manifest = manifests[0]
    value = json.loads(manifest.read_text(encoding="utf-8"))
    expected = {"schemaVersion", "sourceRelativePath", "harnessPath", "inputDomainId"}
    if not isinstance(value, Mapping) or set(value) != expected:
        raise ValueError("explicit harness fields are invalid: " + str(manifest))
    if value.get("schemaVersion") != EXPLICIT_HARNESS_SCHEMA:
        raise ValueError("explicit harness schema is unsupported: " + str(manifest))
    for name in ("sourceRelativePath", "harnessPath", "inputDomainId"):
        if not isinstance(value.get(name), str) or not str(value[name]).strip():
            raise ValueError("explicit harness " + name + " is invalid: " + str(manifest))
    if value["sourceRelativePath"] != relative.as_posix():
        raise ValueError("explicit harness sourceRelativePath does not match corpus source")
    raw_harness = Path(str(value["harnessPath"]))
    harness = (manifest.parent / raw_harness).resolve()
    if raw_harness.is_absolute() or not harness.is_file():
        raise ValueError("explicit harness path is unsafe or unavailable: " + str(manifest))
    try:
        harness.relative_to(manifest.parent.resolve())
    except ValueError as exc:
        raise ValueError("explicit harness escapes its manifest directory") from exc
    return {
        "manifestPath": str(manifest), "manifestDigest": _digest(manifest),
        "harnessPath": str(harness), "harnessDigest": _digest(harness),
        "inputDomainId": str(value["inputDomainId"]),
    }


def _privileged_binding(
    source: Path, source_root: Path, binding_root: Path | None,
    environment_id: str,
) -> dict[str, object] | None:
    """Load one content-addressed L2-C binding; never infer a privileged route."""
    if binding_root is None:
        return None
    relative = source.relative_to(source_root).as_posix()
    path = (binding_root / (relative + ".privileged.json")).resolve()
    if not path.is_file():
        return None
    try:
        path.relative_to(binding_root)
    except ValueError as exc:
        raise ValueError("privileged binding escapes its configuration directory") from exc
    value = json.loads(path.read_text(encoding="utf-8"))
    fields = {"schemaVersion", "sourceRelativePath", "sourceCapability",
              "targetCapability", "runnerConfig", "bindingIdentity"}
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError("privileged binding fields are incomplete or unknown: " + relative)
    payload = dict(value); identity = payload.pop("bindingIdentity")
    if (value.get("schemaVersion") != PRIVILEGED_BINDING_SCHEMA
            or value.get("sourceRelativePath") != relative
            or identity != _identity(payload)):
        raise ValueError("privileged binding identity/source association is invalid: " + relative)
    source_cap = value.get("sourceCapability")
    target_cap = value.get("targetCapability")
    if source_cap not in {"spike", "qemu-system", "controlled-linux-guest", "real-riscv"}:
        raise ValueError("privileged source capability is invalid: " + relative)
    if target_cap not in {"native", "logical-csr-runtime", "system-adapter",
                          "vmm-adapter", "debug-adapter", "emulator-only"}:
        raise ValueError("privileged target capability is invalid: " + relative)
    raw_config = value.get("runnerConfig")
    if not isinstance(raw_config, Mapping):
        raise ValueError("privileged runner config is missing: " + relative)
    config = dict(raw_config)
    declared_environment = config.get("requiredEnvironmentId")
    if declared_environment not in {None, environment_id}:
        raise ValueError("privileged binding environment identity is inconsistent: " + relative)
    config["schemaVersion"] = "riscv2x86.l2-privileged-runner.v2"
    config["requiredEnvironmentId"] = environment_id
    for name in ("initialStatePath", "privilegedManifestPath", "csrRouteContractPath"):
        item = config.get(name)
        if not isinstance(item, str) or not item:
            raise ValueError("privileged runner path is missing: " + name)
        raw_path = Path(item)
        resolved = raw_path.resolve() if raw_path.is_absolute() else (path.parent / raw_path).resolve()
        if not resolved.is_file():
            raise ValueError("privileged runner input is unavailable: " + str(resolved))
        config[name] = str(resolved)
    base = config.get("baseEffectRunner")
    if not isinstance(base, Mapping):
        raise ValueError("privileged base effect runner is missing")
    base = dict(base)
    for name in ("operandAuthoritySidecarPath", "effectAuthoritySidecarPath"):
        item = base.get(name)
        if not isinstance(item, str) or not item:
            raise ValueError("privileged effect sidecar path is missing: " + name)
        raw_path = Path(item)
        base[name] = str(raw_path.resolve() if raw_path.is_absolute()
                         else (path.parent / raw_path).resolve())
    config["baseEffectRunner"] = base
    from .l2_privileged_runner import load_l2_privileged_runner_config
    parsed = load_l2_privileged_runner_config(config)
    source_kind_capability = {
        "spike": "spike", "qemu-system": "qemu-system",
        "controlled-linux-guest": "controlled-linux-guest", "real-riscv": "real-riscv",
    }[parsed.source_runner.runner_kind]
    target_mode_capability = {
        "ordinary-user-process": "native", "logical-csr-runtime": "logical-csr-runtime",
        "system-adapter": "system-adapter", "vmm-adapter": "vmm-adapter",
        "debug-adapter": "debug-adapter", "emulator-only": "emulator-only",
    }[parsed.target_runner.target_execution_mode]
    if source_kind_capability != source_cap or target_mode_capability != target_cap:
        raise ValueError("privileged binding capability does not match runner kind/mode: " + relative)
    return {"identity": identity, "config": config,
            "sourceCapability": source_cap, "targetCapability": target_cap,
            "path": str(path)}


def _explicit_l2_providers(
    source: Path, source_root: Path, provider_root: Path | None,
) -> tuple[tuple[dict[str, object], ...], tuple[str, ...]]:
    """Load a source-bound provider plug-in manifest without guessing bindings."""
    if provider_root is None:
        return (), ()
    relative = source.relative_to(source_root).as_posix()
    path = (provider_root / (relative + ".l2-providers.json")).resolve()
    if not path.is_file():
        return (), ()
    try:
        path.relative_to(provider_root)
    except ValueError as exc:
        raise ValueError("explicit L2 provider manifest escapes its directory") from exc
    value = json.loads(path.read_text(encoding="utf-8"))
    fields = {"schemaVersion", "sourceRelativePath", "sourceDigest",
              "environmentCapabilities",
              "providers", "manifestIdentity"}
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError("explicit L2 provider manifest fields are incomplete or unknown")
    payload = dict(value); identity = payload.pop("manifestIdentity")
    if (value.get("schemaVersion") != L2_EXPLICIT_PROVIDER_MANIFEST_SCHEMA
            or value.get("sourceRelativePath") != relative
            or value.get("sourceDigest") != _digest(source)
            or identity != _identity(payload)):
        raise ValueError("explicit L2 provider manifest identity/source binding is invalid")
    raw_providers = value.get("providers")
    environment_capabilities = value.get("environmentCapabilities")
    if not isinstance(raw_providers, list) or not raw_providers:
        raise ValueError("explicit L2 provider manifest requires providers")
    if (not isinstance(environment_capabilities, list)
            or environment_capabilities != sorted(set(environment_capabilities))
            or not all(isinstance(item, str) and item for item in environment_capabilities)):
        raise ValueError("explicit L2 provider environment capabilities are invalid")
    providers = []
    for raw in raw_providers:
        if not isinstance(raw, Mapping):
            raise ValueError("explicit L2 provider descriptor is malformed")
        parsed = provider_from_dict(raw)
        if parsed.binding_kind is not L2BindingKind.EXPLICIT:
            raise ValueError("explicit L2 provider manifest contains a non-explicit provider")
        if parsed.validator_type == "l2-explicit-harness":
            from .l2_explicit_harness import validate_explicit_l2_harness_provider
            validate_explicit_l2_harness_provider(parsed)
        if parsed.validator_type == "l2-instruction-visibility-harness":
            from .l2_instruction_visibility_runner import validate_provider
            validate_provider(parsed)
        if parsed.validator_type == "controlled-system-validation":
            from .controlled_system_runner import validate_provider as validate_system_provider
            validate_system_provider(parsed)
        if parsed.validator_type == "controlled-time-validation":
            from .time_trace_runner import validate_provider
            validate_provider(parsed)
        providers.append(dict(raw))
    return tuple(providers), tuple(environment_capabilities)


def prepare_automatic_inventory(
    input_path: str | Path, inventory_directory: str | Path, *, frontend: str | Path,
    timeout: int = 60, allow_functional_fallbacks: bool = False, closed_program: bool = False,
    l3_producer_timeout: int = 120,
    harness_directory: str | Path | None = None,
    privileged_config_directory: str | Path | None = None,
    l2_provider_directory: str | Path | None = None,
    l3_provider_directory: str | Path | None = None,
    l3_memory_backend: str | Path | None = None,
    l3_control_backend: str | Path | None = None,
    l3_program_backend: str | Path | None = None,
    l3_fence_backend: str | Path | None = None,
    l3_scoped_fence: bool = False,
    l3_atomic_backend: str | Path | None = None,
    l3_lrsc_backend: str | Path | None = None,
    l3_mechanism_selections: str | Path | None = None,
    l3_cache_model: str | Path | None = None,
    l3_intent_producer_directory: str | Path | None = None,
    atomic_authority_directory: str | Path | None = None,
    csr_authority_directory: str | Path | None = None,
    csr_execution_directory: str | Path | None = None,
    csr_architecture_directory: str | Path | None = None,
    csr_environment_contract_directory: str | Path | None = None,
    instruction_stream_sync_directory: str | Path | None = None,
    l3_diagnostic: bool = False,
    system_l3: bool = False,
    experiment_environment: str | Path | None = None,
    project_build_contract: str | Path | None = None,
    selected_sources: frozenset[Path] | None = None,
) -> dict[str, object]:
    root, inventory = Path(input_path).resolve(), Path(inventory_directory).resolve()
    sources = ([root] if root.is_file() else
               sorted(item for item in root.rglob("*.c")
                      if not item.name.endswith(".harness.c")))
    if selected_sources is not None:
        sources = [item for item in sources if item in selected_sources]
        if not sources or set(sources) != selected_sources:
            raise ValueError('L3_LOCAL_SOURCE_SET_CHANGED')
    source_root = root.parent if root.is_file() else root
    project_contract=None
    if project_build_contract is not None:
        if not root.is_file():raise ValueError('PROJECT_SINGLE_BUILD_VARIANT_INPUT_REQUIRED')
        from .project_build_contract import load as load_project
        project_contract=load_project(project_build_contract,source=root)
    if type(l3_producer_timeout) is not int or not 1 <= l3_producer_timeout <= 3600:
        raise ValueError('L3_PRODUCER_TIMEOUT_INVALID')
    trace_backend=None; trace_model=None;trace_selections=None
    if l3_mechanism_selections is not None:
        if any(x is not None for x in (l3_memory_backend,l3_control_backend,l3_program_backend,l3_fence_backend,l3_atomic_backend,l3_lrsc_backend,l3_cache_model)):
            raise ValueError('L3_MECHANISM_SELECTION_CONFLICT')
        from .l3_mechanism_selection import load
        trace_selections=load(l3_mechanism_selections)
        l3_memory_backend=next(iter(trace_selections.values()))['path']
    trace_lrsc=l3_lrsc_backend is not None
    if trace_lrsc:
        if any(x is not None for x in (l3_memory_backend,l3_control_backend,l3_program_backend,l3_fence_backend,l3_atomic_backend,l3_cache_model)):
            raise ValueError('L3_LRSC_BACKEND_SELECTION_CONFLICT')
        l3_memory_backend=l3_lrsc_backend
    trace_atomic=l3_atomic_backend is not None
    if trace_atomic:
        if any(x is not None for x in (l3_memory_backend,l3_control_backend,l3_program_backend,l3_fence_backend,l3_cache_model)):
            raise ValueError('L3_ATOMIC_BACKEND_SELECTION_CONFLICT')
        l3_memory_backend=l3_atomic_backend
    trace_fence=l3_fence_backend is not None
    if l3_scoped_fence and not trace_fence:
        raise ValueError('L3_SCOPED_FENCE_BACKEND_REQUIRED')
    if trace_fence:
        if any(x is not None for x in (l3_memory_backend,l3_control_backend,l3_program_backend,l3_cache_model)):
            raise ValueError('L3_FENCE_BACKEND_SELECTION_CONFLICT')
        l3_memory_backend=l3_fence_backend
    trace_control=l3_control_backend is not None
    trace_program=l3_program_backend is not None
    if trace_program:
        if l3_memory_backend is not None or l3_control_backend is not None or l3_cache_model is not None:
            raise ValueError('L3_PROGRAM_BACKEND_SELECTION_CONFLICT')
        l3_memory_backend=l3_program_backend
    if trace_control:
        if l3_memory_backend is not None or l3_cache_model is not None:
            raise ValueError('L3_CONTROL_BACKEND_SELECTION_CONFLICT')
        l3_memory_backend=l3_control_backend
    if l3_memory_backend is not None:
        if any(x is not None for x in (l3_provider_directory,l3_intent_producer_directory,experiment_environment,
                privileged_config_directory,l2_provider_directory,csr_environment_contract_directory,instruction_stream_sync_directory)) or l3_diagnostic:
            raise ValueError('L3_TRACE_EXPLICIT_ROUTE_MIXING_UNSUPPORTED')
        if trace_selections is not None:
            from .l3_mechanism_selection import LOCAL, local_policy
            key=next(iter(trace_selections))
            selection_kind=LOCAL.get(key,key)
            if selection_kind=='memory':
                from .l3_memory_backend import validate_backend
            elif selection_kind=='joint':
                from .l3_joint_backend import validate as validate_backend
            elif selection_kind=='lrsc':
                from .l3_lrsc_backend import validate as validate_backend
            elif selection_kind=='atomic':
                from .l3_atomic_backend import validate as validate_backend
            elif selection_kind=='fence':
                from .l3_fence_backend import validate as validate_backend
            elif selection_kind=='control':
                from .l3_control_backend import validate as validate_backend
            else:
                from .l3_program_backend import validate as validate_backend
        elif trace_lrsc:
            from .l3_lrsc_backend import validate as validate_backend
        elif trace_atomic:
            from .l3_atomic_backend import validate as validate_backend
        elif trace_fence:
            from .l3_fence_backend import validate as validate_backend
        elif trace_program:
            from .l3_program_backend import validate as validate_backend
        elif trace_control:
            from .l3_control_backend import validate as validate_backend
        else:
            from .l3_memory_backend import validate_backend
        from .l3_cache_model import validate as validate_cache_model
        trace_backend=validate_backend(l3_memory_backend)
        if l3_cache_model is not None:
            trace_model=validate_cache_model(json.loads(Path(l3_cache_model).read_text()))
    elif l3_cache_model is not None:
        raise ValueError('L3_CACHE_MODEL_BACKEND_REQUIRED')
    environment_resolution=None
    if experiment_environment is not None:
        from .experiment_environment import load_environment
        resolved,environment_resolution=load_environment(experiment_environment,source=root,overrides={
            "harness_directory":harness_directory,"privileged_config_directory":privileged_config_directory,
            "l2_provider_directory":l2_provider_directory,"l3_provider_directory":l3_provider_directory,
            "l3_intent_producer_directory":l3_intent_producer_directory,
            "atomic_authority_directory":atomic_authority_directory,"csr_authority_directory":csr_authority_directory,
            "csr_architecture_directory":csr_architecture_directory,
            "csr_environment_contract_directory":csr_environment_contract_directory,
            "instruction_stream_sync_directory":instruction_stream_sync_directory})
        harness_directory=resolved.get("harness_directory")
        privileged_config_directory=resolved.get("privileged_config_directory")
        l2_provider_directory=resolved.get("l2_provider_directory")
        l3_provider_directory=resolved.get("l3_provider_directory")
        l3_intent_producer_directory=resolved.get("l3_intent_producer_directory")
        atomic_authority_directory=resolved.get("atomic_authority_directory")
        csr_authority_directory=resolved.get("csr_authority_directory")
        csr_architecture_directory=resolved.get("csr_architecture_directory")
        csr_environment_contract_directory=resolved.get("csr_environment_contract_directory")
        instruction_stream_sync_directory=resolved.get("instruction_stream_sync_directory")
    harness_root = None if harness_directory is None else Path(harness_directory).resolve()
    if harness_root is not None and not harness_root.is_dir():
        raise ValueError("explicit harness directory is unavailable")
    privileged_root = (None if privileged_config_directory is None
                       else Path(privileged_config_directory).resolve())
    if privileged_root is not None and not privileged_root.is_dir():
        raise ValueError("privileged configuration directory is unavailable")
    provider_root = (None if l2_provider_directory is None
                     else Path(l2_provider_directory).resolve())
    if provider_root is not None and not provider_root.is_dir():
        raise ValueError("explicit L2 provider directory is unavailable")
    l3_root = None if l3_provider_directory is None else Path(l3_provider_directory).resolve()
    if l3_root is not None and not l3_root.is_dir():
        raise ValueError("L3 provider directory is unavailable")
    l3_intent_root = (None if l3_intent_producer_directory is None
                      else Path(l3_intent_producer_directory).resolve())
    if l3_intent_root is not None and not l3_intent_root.is_dir():
        raise ValueError("L3 intent producer directory is unavailable")
    atomic_root = (None if atomic_authority_directory is None
                   else Path(atomic_authority_directory).resolve())
    if atomic_root is not None and not atomic_root.is_dir():
        raise ValueError("atomic authority directory is unavailable")
    execution_root = None if csr_execution_directory is None else Path(csr_execution_directory).resolve()
    if execution_root is not None and (not execution_root.is_dir() or experiment_environment is not None
            or l3_memory_backend is not None or project_build_contract is not None):
        raise ValueError("CSR execution directory unavailable or conflicting environment")
    csr_architecture_root = None if csr_architecture_directory is None else Path(csr_architecture_directory).resolve()
    if csr_architecture_root is not None and not csr_architecture_root.is_dir():
        raise ValueError("CSR architecture profile directory is unavailable")
    csr_root = (None if csr_authority_directory is None
                else Path(csr_authority_directory).resolve())
    if csr_root is not None and not csr_root.is_dir():
        raise ValueError("CSR authority directory is unavailable")
    csr_environment_root = (
        None if csr_environment_contract_directory is None
        else Path(csr_environment_contract_directory).resolve()
    )
    if csr_environment_root is not None and not csr_environment_root.is_dir():
        raise ValueError("CSR environment contract directory is unavailable")
    instruction_stream_root = (
        None if instruction_stream_sync_directory is None
        else Path(instruction_stream_sync_directory).resolve()
    )
    if instruction_stream_root is not None and not instruction_stream_root.is_dir():
        raise ValueError("instruction-stream synchronization directory is unavailable")
    if l3_diagnostic and l3_root is None:
        raise ValueError("L3 diagnostic profile requires a provider directory")
    if not sources:
        raise ValueError("automatic evaluation found no C sources")
    if inventory.exists():
        raise ValueError("automatic inventory exists; refusing to overwrite")
    frontend_path = Path(frontend).resolve()
    if not frontend_path.is_file() or not frontend_path.stat().st_mode & 0o111:
        raise ValueError("riscv2x86 frontend is unavailable")
    inventory.mkdir(parents=True)
    architecture_template_path=None
    if environment_resolution is not None:
        _write_json(inventory / "experiment-environment.json",environment_resolution)
        if environment_resolution["architectureTemplate"] is not None:
            architecture_template_path=inventory / "csr-architecture-template.json"
            _write_json(architecture_template_path,environment_resolution["architectureTemplate"])
    privileged_environment_id = "auto-rv64gc-privileged-x86-v2"
    privileged_bindings = {
        source: _privileged_binding(source, source_root, privileged_root,
                                    privileged_environment_id)
        for source in sources
    }
    source_capabilities = {"qemu"}
    target_capabilities = {"native"}
    for binding in privileged_bindings.values():
        if binding is not None:
            source_capabilities.add(str(binding["sourceCapability"]))
            target_capabilities.add(str(binding["targetCapability"]))
    environment_id = (privileged_environment_id
                      if any(item is not None for item in privileged_bindings.values())
                      else "auto-rv64gc-qemu-x86-native-v1")
    environment = {"schemaVersion": "riscv2x86.target-environment.v1",
                   "environmentId": environment_id,
                   "sourceIsa": "rv64gc", "sourceAbi": "lp64d",
                   "targetIsa": "x86_64", "targetAbi": "sysv_amd64",
                   "sourceRunnerCapabilities": sorted(source_capabilities),
                   "targetRunnerCapabilities": sorted(target_capabilities),
                   "sanitizerCapabilities": ["asan", "none", "ubsan"],
                   "runtimeIdentity": "riscv2x86-runtime-v1",
                   "loaderIdentity": "linux-elf-loader-v1"}
    _write_json(inventory / "config/target-environment.json", environment)
    entries = []
    for source in sources:
        relative = source.relative_to(source_root).as_posix()
        case_id = re.sub(r"[^A-Za-z0-9_.-]+", "-", relative[:-2].replace("/", "--")).strip("-")
        case_dir = inventory / "cases" / case_id
        from .contract_resolution import resolve_contract_files
        contract_resolution = resolve_contract_files(source, relative, (
            ("csr_architecture", csr_architecture_root, ".csr-architecture.json"),
            *((("csr_execution", execution_root, ".csr-execution.json"),) if execution_root else ()),
            ("csr_authority", csr_root, ".csr-authority.json"),
            ("csr_environment", csr_environment_root, ".csr-environment.json"),
            ("privileged_environment", privileged_root, ".privileged-environment.json"),
            ("instruction_stream_sync", instruction_stream_root, ".instruction-stream-sync.json"),
            ("l2_provider", provider_root, ".l2-providers.json"),
        ))
        if architecture_template_path is not None:
            from .route_authority import content_identity
            record=next(x for x in contract_resolution["contracts"] if x["family"]=="csr_architecture")
            record.update(artifactPath=str(architecture_template_path),artifactDigest=_digest(architecture_template_path),
                disposition="template_selected_pending_frontend_binding")
            contract_resolution["resolutionIdentity"]=content_identity({k:v for k,v in contract_resolution.items() if k!="resolutionIdentity"})
        _write_json(case_dir / "contract-resolution.json", contract_resolution)
        explicit = _explicit_harness(source, source_root, harness_root)
        privileged_binding = privileged_bindings[source]
        explicit_l2_providers, explicit_environment_capabilities = _explicit_l2_providers(
            source, source_root, provider_root,
        )
        l3_binding = None
        if l3_root is not None:
            binding_path = l3_root / (relative + ".l3-providers.json")
            if binding_path.is_file():
                raw_binding = json.loads(binding_path.read_text(encoding="utf-8"))
                required_fields = {"schemaVersion", "sourceRelativePath", "sourceDigest",
                                   "executionProfile", "environmentId", "sourceCapabilities",
                                   "targetCapabilities", "providers", "manifestIdentity"}
                if (not isinstance(raw_binding, Mapping) or set(raw_binding) != required_fields
                        or raw_binding["schemaVersion"] != "riscv2x86.l3-batch-provider-binding.v1"
                        or raw_binding["sourceRelativePath"] != relative
                        or raw_binding["sourceDigest"] != _digest(source)
                        or raw_binding["environmentId"] != environment_id
                        or raw_binding["executionProfile"] != "rv64gc-user-to-x86_64-user"
                        or raw_binding["manifestIdentity"] != _identity({
                            key: value for key, value in raw_binding.items()
                            if key != "manifestIdentity"})):
                    raise ValueError("L3 provider binding is stale or malformed: " + str(binding_path))
                for key in ("sourceCapabilities", "targetCapabilities"):
                    values = raw_binding[key]
                    if (not isinstance(values, list) or values != sorted(set(values))
                            or any(not isinstance(value, str) or not value for value in values)):
                        raise ValueError("L3 provider capabilities are malformed")
                providers = raw_binding["providers"]
                if not isinstance(providers, list) or not providers:
                    raise ValueError("L3 provider list must be nonempty")
                parsed = [l3_provider_from_dict(item) for item in providers]
                ids = [item.provider_id for item in parsed]
                if ids != sorted(set(ids)):
                    raise ValueError("L3 providers must be sorted and unique")
                l3_binding = raw_binding
        try:
            has_main, functions = (inspect_entry_points(source,project_contract=project_contract)
                                   if project_contract is not None else inspect_entry_points(source))
            program_id = _identity({
                "schemaVersion": "riscv2x86.source-program.v1",
                "sourceRelativePath": relative,
                "sourceDigest": _digest(source),
                **({'projectBuildContractIdentity':project_contract['contractIdentity']} if project_contract is not None else {}),
            })
            for function in functions:
                function["programId"] = program_id
            inspection_error = ""
        except ValueError as exc:
            has_main, functions, inspection_error = False, (), str(exc)
        profile = "functional" if explicit is not None or not inspection_error else "build"
        plan = {"schemaVersion": "riscv2x86.validation-plan.v1",
                "planId": f"auto-{case_id}-{profile}-v1", "profile": profile,
                "sourceRunner": "qemu", "targetRunner": "native", "seed": 20260910,
                "timeoutSeconds": timeout, "runtimeRegistryVersion": "auto-registry-v1",
                "experimentContractId": ""}
        has_memory_objects = any(item.get("pointerParameters") for item in functions)
        has_four_argument_function = any(item.get("arity") == 4 for item in functions)
        mode = ("explicit-common-harness" if explicit is not None else
                "main" if has_main else
                "memory-object-functions" if has_memory_objects else
                "branch-domain-functions" if has_four_argument_function else
                "scalar-functions")
        link_kind = "executable" if has_main else "shared_library"
        translation = [sys.executable, "-m", "riscv2x86_py.automatic_translation_command",
                       "--frontend", str(frontend_path),
                       "--source", "${SOURCE_ROOT}/" + relative,
                       "--source-root", "${SOURCE_ROOT}",
                       "--report", "${TRANSLATED_REPORT}",
                       "--validation-plan", str((case_dir / "validation-plan.json").resolve())]
        if project_contract is not None:
            translation.extend(['--project-build-contract',str(Path(project_build_contract).resolve())])
        if l3_intent_root is not None:
            intent_manifest = l3_intent_root / (relative + ".l3-intent-producer.json")
            if intent_manifest.is_file():
                from .l3_intent_ingress import validate_manifest
                validate_manifest(json.loads(intent_manifest.read_text()), source)
                translation.extend(("--l3-intent-producer", str(intent_manifest)))
        if trace_backend is not None:
            from .l3_intent_ingress import producer_manifest
            module='l3_lrsc_intent' if trace_lrsc else 'l3_atomic_intent' if trace_atomic else 'l3_fence_intent' if trace_fence else ('l3_program_intent' if trace_program else ('l3_control_intent' if trace_control else 'l3_trace_intent'))
            implementation=Path(__file__).with_name(module+'.py').resolve()
            command=[sys.executable,'-m','riscv2x86_py.'+module,'--implementation',str(implementation)]
            if trace_selections is not None:
                module='l3_mechanism_selection';implementation=Path(__file__).with_name(module+'.py').resolve()
                command=[sys.executable,'-m','riscv2x86_py.'+module,'--implementation',str(implementation),'--selection-file',str(Path(l3_mechanism_selections).resolve())]
            from .l3_implementation_dependencies import implementation_dependencies
            dependencies=implementation_dependencies()
            for dependency in dependencies:
                command.extend(('--dependency',str(implementation.parent/dependency)))
            if l3_scoped_fence:
                command.append('--scoped')
            if trace_model is not None:
                model_path=case_dir/'cache-model-selection.json'
                _write_json(model_path,trace_model)
                command.extend(('--cache-model-file',str(model_path.resolve())))
            producer_path=case_dir/'memory-intent-producer.json'
            _write_json(producer_path,producer_manifest(source,command,
                'registered obligation-first compiler-region data-access policy; no physical hardware claim',
                timeout=l3_producer_timeout))
            translation.extend(('--l3-intent-producer',str(producer_path.resolve())))
        translation.extend(("--csr-target-build-contract", "automatic-gcc-separate-tu-no-lto-v1"))
        if allow_functional_fallbacks:
            translation.append("--allow-functional-fallbacks")
        if atomic_root is not None:
            atomic_sidecar = atomic_root / (relative + ".atomic-authority.json")
            if atomic_sidecar.is_file():
                translation.extend(("--atomic-authority-sidecar", str(atomic_sidecar)))
        if architecture_template_path is not None:
            translation.extend(("--csr-architecture-template",str(architecture_template_path)))
        if csr_architecture_root is not None:
            profile = csr_architecture_root / (relative + ".csr-architecture.json")
            if profile.is_file():
                translation.extend(("--csr-architecture-profile", str(profile)))
        if csr_root is not None:
            csr_sidecar = csr_root / (relative + ".csr-authority.json")
            if csr_sidecar.is_file():
                translation.extend(("--csr-authority-sidecar", str(csr_sidecar)))
        if execution_root is not None:
            record = next(x for x in contract_resolution["contracts"] if x["family"] == "csr_execution")
            if record["disposition"] == "invalid":
                raise ValueError("CSR execution contract is not a file")
            if record["disposition"] == "resolved_pending_validation":
                translation.extend(("--csr-execution-binding", record["artifactPath"], record["artifactDigest"]))
        if csr_environment_root is not None:
            csr_environment = csr_environment_root / (relative + ".csr-environment.json")
            if csr_environment.is_file():
                translation.extend(("--csr-environment-contract", str(csr_environment)))
        if privileged_root is not None:
            environment_sidecar = privileged_root / (relative + ".privileged-environment.json")
            if environment_sidecar.is_file():
                translation.extend(("--privileged-environment-sidecar",
                                    str(environment_sidecar)))
        if instruction_stream_root is not None:
            sync_registry = instruction_stream_root / (relative + ".instruction-stream-sync.json")
            if sync_registry.is_file():
                translation.extend(("--instruction-stream-sync-registry", str(sync_registry)))
        validators: dict[str, object] = {
            "L0": {"type": "automatic-l0-build-matrix", "config": {
                "schemaVersion": "riscv2x86.auto-l0-runner.v1",
                "sourcePath": "${SOURCE_PATH}", "sourceDigest": "${SOURCE_DIGEST}",
                "targetPath": "${TARGET_PATH}", "targetDigest": "${TARGET_DIGEST}",
                "workDirectory": "${WORK_DIR}/automatic-l0/${ATTEMPT_ID}",
                "linkKind": link_kind, "timeoutSeconds": timeout}},
        }
        if explicit is not None or not inspection_error:
            limitations = (
                [
                    "memory-order-and-microarchitecture-not-observed-by-l1",
                    "undeclared-memory-and-global-side-effects-not-observed-by-l1",
                ]
                if any(item.get("returnType") == "void" for item in functions)
                else []
            )
            observation_contract = "process-and-declared-return-values-v1"
            dimensions = ["exit_code", "stderr", "stdout", "termination"]
            input_domain = "boundary-and-fixed-random-v1"
            if mode == "memory-object-functions":
                observation_contract = "process-declared-return-and-memory-objects-v1"
                dimensions = ["declared_memory_objects", "exit_code", "stderr", "stdout",
                              "termination"]
                input_domain = "aligned-memory-object-boundary-v1"
                limitations = sorted(set(limitations) | {
                    "aliasing-and-overlap-not-observed-by-automatic-l1",
                    "unaligned-and-out-of-bounds-access-not-observed-by-automatic-l1",
                })
            elif mode == "branch-domain-functions":
                input_domain = "branch-four-argument-boundaries-v1"
                limitations = sorted(set(limitations) | {
                    "control-flow-event-trace-not-observed-by-l1",
                })
            if mode == "memory-object-functions" and any(len(f.get('pointerParameters',[]))>1 for f in functions):
                input_domain = "typed-object-layout-invocations-v1"
                limitations = sorted((set(limitations)-{"aliasing-and-overlap-not-observed-by-automatic-l1"}) | {
                    "listed-valid-alias-layouts-only-not-exhaustive-alias-domain",
                })
            l1_config = {
                "schemaVersion": "riscv2x86.auto-l1-runner.v3", "mode": mode,
                "sourcePath": "${SOURCE_PATH}", "sourceDigest": "${SOURCE_DIGEST}",
                "targetPath": "${TARGET_PATH}", "targetDigest": "${TARGET_DIGEST}",
                "functions": list(functions), "workDirectory": "${WORK_DIR}/automatic-l1/${ATTEMPT_ID}",
                "replayDirectory": "${REPLAY_DIR}/${ATTEMPT_ID}-l1",
                "timeoutSeconds": timeout, "seed": 20260910,
                "qemuBinary": shutil.which("qemu-riscv64") or "qemu-riscv64",
                "harnessPath": "" if explicit is None else explicit["harnessPath"],
                "harnessDigest": "" if explicit is None else explicit["harnessDigest"],
                "harnessManifestPath": "" if explicit is None else explicit["manifestPath"],
                "harnessManifestDigest": "" if explicit is None else explicit["manifestDigest"],
                "inputDomainId": (input_domain if explicit is None
                                  else explicit["inputDomainId"]),
                "observationContract": observation_contract,
                "observableDimensions": dimensions,
                "semanticLimitations": limitations}
            validators["L1"] = {
                "type": "automatic-l1-functional-differential", "config": l1_config,
            }
            def fragment_observation_capable(item):
                """Return whether the runner can resolve this function per fragment.

                A complete boundary proves a single-fragment function immediately.
                A compiler v2 boundary may be incomplete solely because the function
                contains multiple asm statements; in that case the catalogue must
                still expose the fragment-scoped runner.  Authority materialization
                and the validator remain responsible for accepting or rejecting each
                individual fragment.  Ad-hoc or unversioned incomplete boundaries do
                not enable an automatic provider.
                """
                arity = item.get("arity")
                boundary = item.get("l2OperandBoundary")
                return bool(
                    isinstance(arity, int) and not isinstance(arity, bool)
                    and 1 <= arity <= 4
                    and isinstance(boundary, Mapping)
                    and (boundary.get("complete") is True
                         or boundary.get("schemaVersion")
                            == "riscv2x86.compiler-operand-boundary.v2")
                )

            # Providers describe executable observation capability, not proof
            # completeness.  Empty fragmentIds deliberately means that the
            # requirement-driven resolver applies the provider independently to
            # every fragment/profile.  A missing per-fragment authority sidecar
            # still yields inconclusive in the validator; it is never inferred
            # from the function-level boundary.
            l2_operand_possible = any(
                fragment_observation_capable(item) for item in functions)
            def composite_boundary(item):
                boundary = item.get("l2OperandBoundary")
                if not isinstance(boundary, Mapping):
                    return False
                asm_ids, params = (boundary.get("asmOperandDeclarationIds"),
                                   boundary.get("parameterDeclarationIds"))
                return (boundary.get("complete") is True
                        and isinstance(asm_ids, list) and isinstance(params, list)
                        and len(asm_ids) - len(params) > 1)
            l2_composite_possible = any(composite_boundary(item) for item in functions)
            operand_config = {
                    "schemaVersion": "riscv2x86.auto-l2-operand-runner.v1",
                    "sourcePath": "${SOURCE_PATH}", "sourceDigest": "${SOURCE_DIGEST}",
                    "targetPath": "${TARGET_PATH}", "targetDigest": "${TARGET_DIGEST}",
                    "translatedReport": "${TRANSLATED_REPORT}",
                    "functions": list(functions),
                    "workDirectory": "${WORK_DIR}/automatic-l2/${ATTEMPT_ID}",
                    "replayDirectory": "${REPLAY_DIR}/${ATTEMPT_ID}-l2",
                    "timeoutSeconds": timeout, "seed": 20260910,
                    "qemuBinary": shutil.which("qemu-riscv64") or "qemu-riscv64"}
            def effect_config(effect_mode):
                return {
                "schemaVersion": "riscv2x86.auto-l2-effect-runner.v1",
                "mode": effect_mode,
                "sourcePath": "${SOURCE_PATH}", "sourceDigest": "${SOURCE_DIGEST}",
                "targetPath": "${TARGET_PATH}", "targetDigest": "${TARGET_DIGEST}",
                "translatedReport": "${TRANSLATED_REPORT}", "functions": list(functions),
                "workDirectory": "${WORK_DIR}/automatic-l2-effects/${ATTEMPT_ID}",
                "replayDirectory": "${REPLAY_DIR}/${ATTEMPT_ID}-l2-effects",
                "timeoutSeconds": timeout,
                "qemuBinary": shutil.which("qemu-riscv64") or "qemu-riscv64"}
            execution_profiles = ["rv64gc-user-to-x86_64-user"]
            def provider(provider_id, dimensions, patterns, capabilities,
                         validator_type, config, binding_kind="automatic", fragment_ids=()):
                return {
                    "providerId": provider_id,
                    "supportedDimensions": sorted(dimensions),
                    "supportedPatterns": sorted(patterns),
                    "requiredCapabilities": sorted(capabilities),
                    "executionProfiles": execution_profiles,
                    "bindingKind": binding_kind,
                    "validatorType": validator_type,
                    "configSchemaVersion": str(config.get("schemaVersion") or ""),
                    "config": config, "fragmentIds": sorted(fragment_ids),
                }
            l2_providers = []
            l2_environment_capabilities = set(explicit_environment_capabilities)
            if l2_operand_possible:
                l2_environment_capabilities.add("logical_operand_observation")
                l2_providers.append(provider(
                    "automatic-l2-operand-v2", [L2Dimension.LOGICAL_OPERANDS.value],
                    ["branch", "jump", "scalar"],
                    ["logical_operand_observation"],
                    "automatic-l2-operand-differential", operand_config,
                ))
                if l2_composite_possible:
                    l2_environment_capabilities.add("composite_fragment_observation")
                    l2_providers.append(provider(
                        "automatic-l2-composite-operand-v1",
                        [L2Dimension.LOGICAL_OPERANDS.value,
                         L2Dimension.SHELL_SEMANTICS.value], ["composite"],
                        ["composite_fragment_observation", "logical_operand_observation",
                         "shell_observation"],
                        "automatic-l2-operand-differential", operand_config,
                    ))
            if l2_operand_possible:
                l2_environment_capabilities.add("shell_observation")
                l2_providers.append(provider(
                    "automatic-l2-scalar-effect-v2", [L2Dimension.SHELL_SEMANTICS.value],
                    ["scalar"], ["shell_observation"],
                    "automatic-l2-effect-differential",
                    effect_config("scalar-effect-functions"),
                ))
            if l2_operand_possible:
                l2_environment_capabilities.update(("control_flow_observation",
                                                    "shell_observation"))
                l2_providers.append(provider(
                    "automatic-l2-control-flow-v1",
                    [L2Dimension.CONTROL_FLOW.value, L2Dimension.SHELL_SEMANTICS.value],
                    ["branch", "jump"],
                    ["control_flow_observation", "shell_observation"],
                    "automatic-l2-effect-differential",
                    effect_config("control-flow-functions"),
                ))
            if any(item.get('compilerContinuationSites') is not None for item in functions):
                l2_environment_capabilities.update(('asm_goto_continuation_observation',
                    'logical_operand_observation','shell_observation'))
                l2_providers.append(provider('automatic-l2-asm-goto-continuation-v1',
                    [L2Dimension.CONTROL_FLOW.value,L2Dimension.LOGICAL_OPERANDS.value,
                     L2Dimension.SHELL_SEMANTICS.value],['asm_goto'],
                    ['asm_goto_continuation_observation','logical_operand_observation','shell_observation'],
                    'automatic-l2-effect-differential',effect_config('asm-goto-continuations')))
            if has_memory_objects and any(item.get('compilerAtomicFunctionScope') is not None for item in functions):
                l2_environment_capabilities.update(('atomic_outcome_observation','logical_operand_observation',
                    'object_relative_memory_observation','shell_observation'))
                l2_providers.append(provider('automatic-l2-atomic-rmw-v1',
                    [L2Dimension.ATOMIC_MEMORY_ORDER.value,L2Dimension.LOGICAL_OPERANDS.value,
                     L2Dimension.MEMORY_EFFECTS.value,L2Dimension.SHELL_SEMANTICS.value],['atomic'],
                    ['atomic_outcome_observation','logical_operand_observation','object_relative_memory_observation','shell_observation'],
                    'automatic-l2-effect-differential',effect_config('atomic-rmw-functions')))
            if has_memory_objects:
                l2_environment_capabilities.update(("logical_operand_observation",
                                                    "object_relative_memory_observation",
                                                    "shell_observation"))
                l2_providers.append(provider(
                    "automatic-l2-memory-object-v1",
                    [L2Dimension.LOGICAL_OPERANDS.value, L2Dimension.MEMORY_EFFECTS.value,
                     L2Dimension.SHELL_SEMANTICS.value],
                    ["memory_load", "memory_store"],
                    ["logical_operand_observation", "object_relative_memory_observation",
                     "shell_observation"],
                    "automatic-l2-effect-differential",
                    effect_config("memory-object-functions"),
                ))
            if functions and any(item.get("arity") == 0 and item.get("returnType") == "void"
                                 for item in functions):
                l2_environment_capabilities.update(("ordering_observation",
                                                    "shell_observation"))
                l2_providers.append(provider(
                    "automatic-l2-fence-ordering-v1",
                    [L2Dimension.MEMORY_EFFECTS.value, L2Dimension.SHELL_SEMANTICS.value],
                    ["fence"],
                    ["ordering_observation", "shell_observation"],
                    "automatic-l2-effect-differential", effect_config("fence-functions"),
                ))
            if privileged_binding is not None:
                l2_environment_capabilities.update((
                    "privileged_route_selection", "privileged_state_observation",
                ))
                l2_providers.append(provider(
                    "explicit-privileged-" + str(privileged_binding["identity"]),
                    [L2Dimension.PRIVILEGED_STATE.value, L2Dimension.TRAP_SEMANTICS.value],
                    ["privileged_read", "privileged_write"],
                    ["privileged_route_selection", "privileged_state_observation"],
                    "l2-privileged-real-runner",
                    privileged_binding["config"], binding_kind="explicit",
                ))
            # Functional fallbacks use the same executable observation boundary
            # as L1, but close a separately typed runtime-mediated L2 relation.
            # Applicability is profile/capability based, never path/name based.
            if allow_functional_fallbacks:
                l2_environment_capabilities.update((
                    "instruction_visibility", "privileged_state_observation",
                    "shell_observation",
                ))
                functional_relation_config = {
                    "schemaVersion":
                        "riscv2x86.auto-l2-functional-relation-runner.v1",
                    "translatedReport": "${TRANSLATED_REPORT}",
                    "l1Config": {
                        **l1_config,
                        "workDirectory":
                            "${WORK_DIR}/automatic-l2-functional/${ATTEMPT_ID}",
                        "replayDirectory":
                            "${REPLAY_DIR}/${ATTEMPT_ID}-l2-functional",
                    },
                }
                l2_providers.append(provider(
                    "automatic-l2-functional-relation-v1",
                    [L2Dimension.MEMORY_EFFECTS.value,
                     L2Dimension.PRIVILEGED_STATE.value,
                     L2Dimension.SHELL_SEMANTICS.value],
                    ["instruction_visibility_fence", "privileged_read"],
                    ["instruction_visibility", "privileged_state_observation",
                     "shell_observation"],
                    "automatic-l2-functional-relation",
                    functional_relation_config,
                    binding_kind="runtime_adapter",
                ))
            if (trace_selections is not None and 'joint' in trace_selections
                    and any(fn.get('compilerJointScope') for fn in functions)):
                from .l2_joint_contract import providers as joint_providers, CAPABILITIES
                l2_environment_capabilities.update(CAPABILITIES)
                l2_providers=joint_providers(effect_config('joint-program-functions'), execution_profiles)
            time_providers=[p for p in explicit_l2_providers if p['validatorType']=='controlled-time-validation']
            if time_providers:
                if len(time_providers)!=1 or len(functions)!=1:
                    raise ValueError('TIME_PROGRAM_OBSERVATION_SCOPE_UNSUPPORTED')
                validators['L1']={'type':'controlled-time-validation','config':time_providers[0]['config']}
            l2_providers.extend(explicit_l2_providers)
            l2_providers.sort(key=lambda item: str(item["providerId"]))
            validators["L2"] = {
                "type": "requirement-driven",
                "config": {
                    "schemaVersion": "riscv2x86.l2-requirement-driven-registry.v3",
                    "requirementManifestPath": "${TRANSLATED_REPORT}.l2-requirements.json",
                    "semanticProfilePath": "${TRANSLATED_REPORT}",
                    "fragmentId": "${FRAGMENT_ID}",
                    # L1 harness mode remains program-level.  L2 selection is
                    # deliberately keyed by the authoritative per-fragment
                    # profile carried by the requirement and resolved plan.
                    "semanticProfileSource": "translated-report",
                    "providerSelectionUnit": "fragment",
                    "environmentCapabilities": sorted(l2_environment_capabilities),
                    "environmentExecutionProfiles": execution_profiles,
                    "executionProfile": "rv64gc-user-to-x86_64-user",
                    "resolvedPlanPath": "${REPLAY_DIR}/${ATTEMPT_ID}-l2-resolved-plan.json",
                    "providers": l2_providers,
                },
            }
            if time_providers:
                # The explicit manifest selects the L1 environment only.
                from .l2_compiler_interface import descriptor as interface_descriptor
                if len(explicit_l2_providers) != 1:
                    raise ValueError('TIME_EXECUTION_ENVIRONMENT_AMBIGUOUS')
                validators['L2'] = interface_descriptor()
            if "L2" in validators:
                profile = "architectural"
                plan["profile"] = profile
                plan["planId"] = f"auto-{case_id}-{profile}-v1"
        if l3_binding is not None:
            if "L2" not in validators or "L1" not in validators:
                raise ValueError("L3 experiment requires registered L0-L2 prerequisites")
            profile = "microarch_diagnostic" if l3_diagnostic else "microarch"
            plan.update(profile=profile, planId=f"auto-{case_id}-{profile}-v1",
                        experimentContractId="resolved-per-fragment")
            validators["L3"] = {"type": "l3-capability-provider-registry", "config": {
                "schemaVersion": "riscv2x86.l3-capability-provider-registry.v1",
                "providers": l3_binding["providers"],
                "executionProfile": l3_binding["executionProfile"],
                "environmentId": l3_binding["environmentId"],
                "sourceCapabilities": l3_binding["sourceCapabilities"],
                "targetCapabilities": l3_binding["targetCapabilities"],
            }}
        if trace_backend is not None:
            if 'L1' not in validators or 'L2' not in validators:
                raise ValueError('L3_TRACE_NORMAL_PREREQUISITES_REQUIRED')
            plan.update(profile='microarch',planId=f'auto-{case_id}-compiler-region-trace-v1',
                        experimentContractId='resolved-per-fragment')
            validators['L3']={'type':'l3-memory-trace-route','config':{
                'schemaVersion':'riscv2x86.compiler-region-trace-route.v1',
                'sourcePath':'${SOURCE_PATH}','targetPath':'${TARGET_PATH}','reportPath':'${TRANSLATED_REPORT}',
                'backendPath':str(Path(l3_memory_backend).resolve()),'backendDigest':_digest(Path(l3_memory_backend)),
                'cacheModel':trace_model,'workDirectory':'${WORK_DIR}/l3-memory-trace/${ATTEMPT_ID}',
                'sampleCount':4,'timeoutSeconds':timeout}}
            if trace_control:
                validators['L3']['type']='l3-control-trace-route'
                validators['L3']['config']['schemaVersion']='riscv2x86.control-trace-route.v1'
                validators['L3']['config']['sampleCount']=None
                validators['L3']['config']['clang']=str(Path(shutil.which('clang') or 'clang').resolve())
            if trace_atomic:
                validators['L3']['type']='l3-atomic-trace-route'
                validators['L3']['config'].update(schemaVersion='riscv2x86.atomic-trace-route.v1',sampleCount=None,clang=str(Path(shutil.which('clang') or 'clang').resolve()))
            if trace_lrsc:
                validators['L3']['type']='l3-lrsc-trace-route'
                validators['L3']['config'].update(schemaVersion='riscv2x86.lrsc-trace-route.v1',sampleCount=None,clang=str(Path(shutil.which('clang') or 'clang').resolve()))
            if trace_fence:
                validators['L3']['type']='l3-fence-trace-route'
                validators['L3']['config'].update(schemaVersion='riscv2x86.fence-trace-route.v1',sampleCount=None,clang=str(Path(shutil.which('clang') or 'clang').resolve()))
                if l3_scoped_fence:
                    from .l2_compiler_interface import descriptor as compiler_interface
                    from .l3_mechanism_contract import EXPERIMENT
                    from .l3_scoped_policy import POLICY
                    validators['L2'] = compiler_interface()
                    validators['L3']['type'] = 'l3-executed-mechanism'
                    validators['L3']['config']['scopePolicy'] = POLICY
                    plan['experimentContractId'] = EXPERIMENT
            if trace_program:
                validators['L3']['type']='l3-program-regions-route'
                validators['L3']['config'].update(schemaVersion='riscv2x86.scalar-program-route.v1',sampleCount=8,
                    workDirectory='${WORK_DIR}/l3-program-regions',clang=str(Path(shutil.which('clang') or 'clang').resolve()))
            if trace_selections is not None:
                route=validators['L3']['config'];route['clang']=str(Path(shutil.which('clang') or 'clang').resolve())
                if local_policy(trace_selections):
                    route['localObservation'] = True
                validators['L3']={'type':'l3-mechanism-route','config':{'schemaVersion':'riscv2x86.l3-mechanism-route.v1',
                    'selectionPath':str(Path(l3_mechanism_selections).resolve()),'selectionDigest':_digest(Path(l3_mechanism_selections)),'routeConfig':route}}
        from .immutable_sync import DOMAIN
        if (closed_program and explicit and explicit["inputDomainId"] == DOMAIN):
            if (has_main or project_contract or "L3" in validators or allow_functional_fallbacks
                    or explicit_l2_providers or "--instruction-stream-sync-registry" in translation):
                raise ValueError("ISS_IMMUTABLE_CONFLICTING_ENVIRONMENT")
            translation.extend(["--closed-program", "--inspection-sysroot", _sysroot(),
                                "--immutable-driver", json.dumps(explicit, sort_keys=True)])
        if (closed_program and mode == "main" and not inspection_error
                and project_contract is None and "L3" not in validators
                and not allow_functional_fallbacks):
            translation.extend(["--closed-program", "--inspection-sysroot", _sysroot()])
        if ((mode == "main" or (selected_sources is not None and mode in
                                 {"memory-object-functions", "branch-domain-functions", "scalar-functions"}))
                and not inspection_error and project_contract is None
                and not allow_functional_fallbacks and "L3" not in validators
                and "--l3-intent-producer" not in translation and "--closed-program" not in translation
                and not explicit_l2_providers and not experiment_environment):
            translation.append("--discover-l3")
        _write_json(case_dir / "validation-plan.json", plan)
        request = {"schemaVersion": "riscv2x86.evaluation-request.v2",
                   "sourceRoot": str(source_root), "sourceRelativePath": relative,
                   "targetRelativePath": relative,
                   "translatedReport": "translation-work/translated_report.json",
                   "attemptArchive": "translation-work/translated_report.json.attempts.json",
                   "validationPlan": str((case_dir / "validation-plan.json").resolve()),
                   "targetEnvironment": str((inventory / "config/target-environment.json").resolve()),
                   "runtimeRegistryTemplate": {"schemaVersion": "riscv2x86.validation-runtime-registry.v2",
                                               "version": "auto-registry-v1", "validators": validators},
                   "translationArtifacts": {},
                   "sourceBuild": {"artifactId": "source-" + case_id, "artifactKind": "object",
                                   "outputRelativePath": "build/source.rv64.o",
                                   "command": ["riscv64-linux-gnu-gcc", "-std=gnu11", "-O0", "-Wall",
                                               "-Wextra", "-Werror", "-march=rv64gc", "-mabi=lp64d",
                                               "-c", "${SOURCE_PATH}", "-o", "${OUTPUT}"]},
                   "targetBuild": {"artifactId": "target-" + case_id, "artifactKind": link_kind,
                                   "outputRelativePath": "build/target" + (".so" if link_kind == "shared_library" else ".x86_64"),
                                   "command": [sys.executable, "-m", "riscv2x86_py.automatic_build_command",
                                               "--target", "${TARGET_PATH}", "--output", "${OUTPUT}",
                                               "--kind", link_kind]},
                   "translationCommand": translation,
                   "comparisonPolicy": (
                       "riscv2x86.comparison-policy.architectural.v1"
                       if "L2" in validators else "riscv2x86.l1-observable-comparison.v1"
                   ),
                   "validationUnit": "program", "validationGroupId": "", "selectedAttemptIds": []}
        if trace_selections and set(trace_selections) <= {'local-atomic','local-lrsc'}:
            if project_contract or explicit_l2_providers or mode != 'main':
                raise ValueError('L3_LOCAL_RMW_MAIN_BUILD_REQUIRED')
            from .l0_local_rmw import configure
            configure(request)
        if any(p['validatorType'] in {'controlled-time-validation','l2-instruction-visibility-harness'} for p in explicit_l2_providers):
            if link_kind != 'shared_library':
                raise ValueError('OBSERVATION_SHARED_LIBRARY_BUILD_REQUIRED')
            from .mechanism_route_checks import source_build_compiler
            request['sourceBuild']={'artifactId':'source-'+case_id,'artifactKind':'shared_library',
                'outputRelativePath':'build/source.rv64.so',
                'command':[source_build_compiler(explicit_l2_providers),'-std=gnu11','-O0','-Wall','-Wextra','-Werror',
                    '-march=rv64gc','-mabi=lp64d','-fPIC','-shared','${SOURCE_PATH}','-o','${OUTPUT}']}
            validators['L0']['config'].update(schemaVersion='riscv2x86.auto-l0-runner.v2',
                sourceCompiler=source_build_compiler(explicit_l2_providers),
                sourceCompilerDigest=_digest(Path(source_build_compiler(explicit_l2_providers))))
        execution_environment = None
        time_providers = [p for p in explicit_l2_providers if p['validatorType'] == 'controlled-time-validation']
        if time_providers:
            if len(time_providers) != 1:
                raise ValueError('TIME_EXECUTION_ENVIRONMENT_AMBIGUOUS')
            from .controlled_time_environment import provider_environment, environment_id as time_environment_id
            execution_environment = provider_environment(time_providers[0])
            case_environment = dict(environment, environmentId=time_environment_id(execution_environment),
                sourceRunnerCapabilities=['custom'], runtimeIdentity=execution_environment['targetMechanism'])
            environment_path = case_dir / 'target-environment.json'
            _write_json(environment_path, case_environment)
            _write_json(case_dir / 'execution-environment.json', execution_environment)
            request['targetEnvironment'] = str(environment_path.resolve())
            plan['sourceRunner'] = 'custom'
            _write_json(case_dir / 'validation-plan.json', plan)
        sync_providers=[p for p in explicit_l2_providers if p['validatorType']=='l2-instruction-visibility-harness']
        if sync_providers:
            if len(sync_providers)!=1 or time_providers:
                raise ValueError('ISS_EXECUTION_ENVIRONMENT_AMBIGUOUS')
            from .local_sync_environment import provider_environment,environment_id as sync_environment_id
            execution_environment=provider_environment(sync_providers[0])
            case_environment=dict(environment,environmentId=sync_environment_id(execution_environment),sourceRunnerCapabilities=['custom'])
            environment_path=case_dir/'target-environment.json'
            _write_json(environment_path,case_environment)
            _write_json(case_dir/'execution-environment.json',execution_environment)
            request['targetEnvironment']=str(environment_path.resolve())
            l1=validators['L1']['config']
            if validators['L1']['type']!='automatic-l1-functional-differential':
                raise ValueError('ISS_FUNCTIONAL_L1_RUNNER_REQUIRED')
            l1.update(schemaVersion='riscv2x86.auto-l1-runner.v4',executionEnvironment=execution_environment,
                qemuBinary=execution_environment['sourceRunnerCommand'][0])
            plan['sourceRunner']='custom'
            _write_json(case_dir/'validation-plan.json',plan)
        system_providers=[p for p in explicit_l2_providers if p['validatorType']=='controlled-system-validation']
        if system_l3 and not system_providers:
            raise ValueError('SYSTEM_L3_EXPLICIT_SYSTEM_PROVIDER_REQUIRED')
        if system_providers:
            if len(explicit_l2_providers)!=1 or l3_binding is not None or trace_backend is not None:
                raise ValueError('SYSTEM_EXECUTION_ENVIRONMENT_AMBIGUOUS')
            from .controlled_system_runner import environment as system_environment, environment_id as system_environment_id
            config=system_providers[0]['config']
            execution_environment=system_environment(config)
            case_environment=dict(environment,environmentId=system_environment_id(execution_environment),
                sourceIsa='rv64i_zicsr',sourceAbi='lp64',sourceRunnerCapabilities=['custom','qemu-system'],
                targetRunnerCapabilities=['logical-csr-runtime'],sanitizerCapabilities=['none'],
                runtimeIdentity='controlled-system-v1',loaderIdentity='qemu-virt-bare-kernel-and-native-elf')
            environment_path=case_dir/'target-environment.json'
            _write_json(environment_path,case_environment)
            _write_json(case_dir/'execution-environment.json',execution_environment)
            request['targetEnvironment']=str(environment_path.resolve())
            for level in ('L0','L1'):
                validators[level]={'type':'controlled-system-validation','config':config}
            # A controlled entry can be outside the ordinary user-mode harness ABI.
            from .l2_compiler_interface import system_descriptor
            validators['L2'] = system_descriptor(config)
            profile = 'architectural'
            plan.update(profile=profile, planId=f'auto-{case_id}-{profile}-v1')
            request['comparisonPolicy'] = 'riscv2x86.comparison-policy.architectural.v1'
            for side,token in (('source','${SOURCE_PATH}'),('target','${TARGET_PATH}')):
                request[side+'Build']={'artifactId':side+'-'+case_id,'artifactKind':'executable',
                    'outputRelativePath':'build/'+side+'-system.elf','command':[
                        sys.executable,'-m','riscv2x86_py.controlled_system_backend','program',
                        '--backend',config['backendPath'],'--side',side,'--source',token,
                        '--symbol',config['scope']['functionSymbol'],'--operation',config['operation'],'--output','${OUTPUT}']}
                if 'observerABI' in config['scope']:
                    request[side+'Build']['command'].extend([
                        '--observer-abi', json.dumps(config['scope']['observerABI'], sort_keys=True)])
            plan['sourceRunner']='custom';plan['targetRunner']='logical-csr-runtime'
            if system_l3:
                from .l3_system_route import POLICY
                from .l3_intent_ingress import producer_manifest
                from .l3_implementation_dependencies import implementation_paths
                if '--l3-intent-producer' in translation:
                    raise ValueError('SYSTEM_L3_INTENT_SELECTION_CONFLICT')
                selected_config=case_dir/'system-l3-observer.json'
                _write_json(selected_config,config)
                implementation=Path(__file__).with_name('l3_system_intent.py').resolve()
                command=[sys.executable,'-m','riscv2x86_py.l3_system_intent',
                         '--implementation',str(implementation),'--config',str(selected_config.resolve())]
                for dependency in implementation_paths():command+=['--dependency',dependency]
                producer_path=case_dir/'system-l3-intent-producer.json'
                _write_json(producer_path,producer_manifest(source,command,
                    'explicit bounded controlled SYSTEM policy; proof replay, actual state protocol and independent audit required',
                    timeout=l3_producer_timeout))
                translation.extend(['--l3-intent-producer',str(producer_path.resolve())])
                profile = 'microarch'
                plan.update(profile=profile, planId=f'auto-{case_id}-controlled-system-l3-v1',
                            experimentContractId=POLICY['policyId'])
                validators['L3']={'type':'controlled-system-l3','config':{
                    'schemaVersion':'riscv2x86.controlled-system-l3-route.v1',
                    'systemConfig':config,'reportPath':'${TRANSLATED_REPORT}'}}
            _write_json(case_dir/'validation-plan.json',plan)
        if project_contract is not None:
            if any(p['validatorType'] in {'controlled-time-validation','l2-instruction-visibility-harness','controlled-system-validation'} for p in explicit_l2_providers):
                raise ValueError('PROJECT_SPECIAL_ENVIRONMENT_BUILD_ADAPTER_REQUIRED')
            for side in ('source','target'):
                spec=request[side+'Build']
                spec['command']=[sys.executable,'-m','riscv2x86_py.automatic_build_command',
                    '--target','${SOURCE_PATH}' if side=='source' else '${TARGET_PATH}',
                    '--output','${OUTPUT}','--kind',spec['artifactKind'],
                    '--translated-report','${TRANSLATED_REPORT}',
                    '--project-build-contract',str(Path(project_build_contract).resolve()),'--project-side',side]
            for level,descriptor in list(validators.items()):
                validators[level]={'type':'project-context-validator','config':{
                    'schemaVersion':'riscv2x86.project-validator.v1','projectBuildContract':project_contract,
                    'translatedReport':'${TRANSLATED_REPORT}',
                    'validator':descriptor}}
        _write_json(case_dir / BATCH_DESCRIPTOR_NAME,
                    {"schemaVersion": BATCH_CASE_SCHEMA, "caseId": case_id,
                     "category": "automatic", "request": request})
        entries.append({"caseId": case_id, "sourceRelativePath": relative,
                        "sourceDigest": _digest(source), "hasMain": has_main,
                        "harnessFunctions": list(functions), "inspectionError": inspection_error,
                        "harnessMode": mode,
                        "explicitHarnessManifest": "" if explicit is None else explicit["manifestPath"],
                        "explicitHarnessDigest": "" if explicit is None else explicit["harnessDigest"],
                        "privilegedBindingIdentity": ("" if privileged_binding is None
                                                       else privileged_binding["identity"]),
                        "privilegedBindingPath": ("" if privileged_binding is None
                                                   else privileged_binding["path"]),
                        "translationContractResolution": contract_resolution,
                        "executionEnvironment": execution_environment,
                        "explicitL2ProviderCount": len(explicit_l2_providers),
                        "l3ProviderCount": len(l3_binding["providers"]) if l3_binding else 0,
                        "l3BindingDigest": _digest(binding_path) if l3_binding else "",
                        "validationProfile": profile})
    payload = {"schemaVersion": AUTO_INVENTORY_SCHEMA, "sourceRoot": str(source_root),
               "frontend": str(frontend_path), "programCount": len(entries), "programs": entries,
               "experimentEnvironment":environment_resolution,
               "statisticsUnits": {"L1": "program", "L2Requirements": "fragment",
                                    "L2SemanticProfile": "fragment",
                                    "L3Intent": "fragment", "L3Execution": "program/entry/campaign",
                                    "translation": "fragment",
                                    "bootstrapCluster": "program"}}
    if trace_backend is not None:
        from .l3_trace_support import identity as trace_identity
        payload['l3ObservationEnvironment']={
            'backendIdentity':trace_backend['backendIdentity'],
            'backendPath':str(Path(l3_memory_backend).resolve()),
            'sourceExecutor':trace_backend['sourceExecutor'],
            'targetExecutor':trace_backend['targetExecutor'],
            'scope':'compiler-asm-region-only',
            'cacheModelIdentity':None if trace_model is None else trace_identity(trace_model),
            'physicalMicroarchitectureClaimed':False,
            'prerequisiteEnvironmentRecordedSeparately':True}
    if trace_selections is not None:
        payload['l3ObservationEnvironment']={'selectionPath':str(Path(l3_mechanism_selections).resolve()),
            'selectionDigest':_digest(Path(l3_mechanism_selections)),'backends':trace_selections,
            'scope':'resolved-per-program-with-full-source-obligations','physicalMicroarchitectureClaimed':False}
    _write_json(inventory / "automatic-inventory.json", payload)
    return payload


def main() -> int:
    if sys.argv[1:2] == ['auto-local']:
        from .l3_local_dispatch import main as dispatch
        return dispatch(sys.argv[2:])
    parser = argparse.ArgumentParser("riscv2x86-auto-evaluate")
    parser.add_argument("--input", required=True, help="C file or corpus directory")
    parser.add_argument("--closed-program", action="store_true",
                        help="Declare private ordinary WB memory and trusted libc without async observers. With an explicit immutable-code-single-thread-static-text-v1 driver, also declare initially coherent immutable executable text and no external writers")
    parser.add_argument("--frontend", required=True)
    parser.add_argument("--output-directory", required=True)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--timeout-seconds", type=int, default=60)
    parser.add_argument("--l3-producer-timeout-seconds", type=int, default=120,
                        help="separate intent producer/replay budget in seconds (1..3600); does not change program execution budget")
    parser.add_argument("--allow-functional-fallbacks", action="store_true")
    parser.add_argument("--harness-directory",
                        help="directory containing <source>.harness.json sidecars")
    parser.add_argument("--privileged-config-directory",
                        help=("directory containing <source>.c.privileged.json evaluation "
                              "bindings and/or <source>.c.privileged-environment.json "
                              "translation environment manifests"))
    parser.add_argument("--l2-provider-directory",
                        help="directory containing <source>.c.l2-providers.json bindings")
    parser.add_argument("--l3-provider-directory",
                        help="directory containing <source>.c.l3-providers.json bindings")
    parser.add_argument("--l3-memory-backend", help="calibrated QEMU API-v1 compiler-region data-access backend (ordinary read/write or bounded register scalar)")
    parser.add_argument("--l3-control-backend", help="separately calibrated compiler-region control-path backend")
    parser.add_argument("--l3-scoped-fence", action="store_true")
    parser.add_argument("--l3-fence-backend", help="separately calibrated executed ordinary-memory fence backend")
    parser.add_argument("--l3-atomic-backend", help="separately calibrated executed direct atomic RMW backend")
    parser.add_argument("--l3-lrsc-backend", help="explicit calibrated single LR/SC route; semantic producer replays independently of backend selection")
    parser.add_argument("--l3-program-backend", help="calibrated ordered multi-region scalar-program backend")
    parser.add_argument("--l3-mechanism-selections", help="explicit calibrated backends selected by complete proof obligations")
    parser.add_argument("--l3-cache-model", help="explicit object-relative cache model; requires --l3-memory-backend")
    parser.add_argument("--l3-intent-producer-directory",
                        help="reviewed <source>.c.l3-intent-producer.json tool selections")
    parser.add_argument("--atomic-authority-directory",
                        help="directory containing <source>.c.atomic-authority.json bindings")
    parser.add_argument("--csr-execution-directory",
                        help="reviewed <source>.c.csr-execution.json sidecars for bound logical CSR state")
    parser.add_argument("--csr-architecture-directory", help="source-bound CSR specification profiles; grants no execution permission")
    parser.add_argument("--csr-authority-directory",
                        help="directory containing <source>.c.csr-authority.json bindings")
    parser.add_argument("--csr-environment-contract-directory",
                        help=("directory containing <source>.c.csr-environment.json "
                              "content-bound runtime contracts"))
    parser.add_argument("--instruction-stream-sync-directory",
                        help=("directory containing <source>.c.instruction-stream-sync.json "
                              "runtime contract registries"))
    parser.add_argument("--system-l3", action="store_true",
                        help="explicit bounded controlled SYSTEM L3; requires its controlled execution environment")
    parser.add_argument("--require-l3", action="store_true",
                        help="require actual complete L0-L3 production evidence for every selected input")
    parser.add_argument("--l3-diagnostic", action="store_true",
                        help="run explicitly bound target-only experiment diagnostics")
    parser.add_argument("--experiment-environment",help="sealed experiment manifest; grants no semantic approval")
    parser.add_argument('--project-build-contract',help='bound project source/target/driver recipes; single build variant')
    args = parser.parse_args()
    output = Path(args.output_directory).resolve()
    inventory = output.with_name(output.name + "-inventory")
    try:
        prepare_automatic_inventory(args.input, inventory, frontend=args.frontend, closed_program=args.closed_program,
                                    timeout=args.timeout_seconds,
                                    l3_producer_timeout=args.l3_producer_timeout_seconds,
                                    allow_functional_fallbacks=args.allow_functional_fallbacks,
                                    harness_directory=args.harness_directory,
                                    privileged_config_directory=args.privileged_config_directory,
                                    l2_provider_directory=args.l2_provider_directory,
                                    l3_provider_directory=args.l3_provider_directory,
                                    l3_memory_backend=args.l3_memory_backend,
                                    l3_control_backend=args.l3_control_backend,
                                    l3_program_backend=args.l3_program_backend,
                                    l3_fence_backend=args.l3_fence_backend,
                                    l3_scoped_fence=args.l3_scoped_fence,
                                    l3_atomic_backend=args.l3_atomic_backend,
                                    l3_lrsc_backend=args.l3_lrsc_backend,
                                    l3_mechanism_selections=args.l3_mechanism_selections,
                                    l3_cache_model=args.l3_cache_model,
                                    l3_intent_producer_directory=args.l3_intent_producer_directory,
                                    atomic_authority_directory=args.atomic_authority_directory,
                                    csr_authority_directory=args.csr_authority_directory,
                                    csr_execution_directory=args.csr_execution_directory,
                                    csr_architecture_directory=args.csr_architecture_directory,
                                    csr_environment_contract_directory=args.csr_environment_contract_directory,
                                    instruction_stream_sync_directory=args.instruction_stream_sync_directory,
                                    l3_diagnostic=args.l3_diagnostic,
                                    system_l3=args.system_l3,
                                    experiment_environment=args.experiment_environment,
                                    project_build_contract=args.project_build_contract)
        result = run_batch_evaluation(inventory / "cases", output, jobs=args.jobs)
    except Exception as exc:
        print(json.dumps({"status": "inconclusive", "reasonCode": "automatic.configuration-error",
                          "detail": f"{type(exc).__name__}: {exc}"}, sort_keys=True))
        return 2
    print(json.dumps({"batchIdentity": result["batchIdentity"], "caseCount": result["caseCount"],
                      "statusCounts": result["statusCounts"], "inventory": str(inventory)}, sort_keys=True))
    if args.require_l3:
        from .l3_production_acceptance import audit_evaluation
        records = []
        for case in result["cases"]:
            try:
                record = audit_evaluation(json.loads((output / case["resultPath"]).read_text()))
            except (OSError, ValueError, TypeError, KeyError) as exc:
                record = {"status": "inconclusive", "reason": str(exc)}
            records.append(dict(record, caseId=case["caseId"]))
        audited = bool(records) and all(r["status"] == "verified" for r in records)
        summarized = (bool(result["cases"]) and result["caseCount"] == len(result["cases"])
                      and result["statusCounts"] == {"verified": len(result["cases"])})
        complete = audited and summarized
        _write_json(output / "l3-production-acceptance.json", {
            "schemaVersion": "riscv2x86.l3-production-acceptance.v1",
            "productionAcceptanceComplete": complete,
            "independentResultAuditComplete": audited, "batchSummaryComplete": summarized,
            "evaluations": records})
        if not audited:
            return 2
        if not summarized:
            return 1
    return 0 if set(result["statusCounts"]).issubset({"verified"}) else 1


if __name__ == "__main__":
    raise SystemExit(main())
