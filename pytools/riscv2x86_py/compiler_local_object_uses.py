"""Report direct local-address arguments and their observed AST uses."""
from collections import defaultdict
import re

from .compiler_call_inventory import extent, symbol


def _with_parents(node, parent=None):
    yield node, parent
    for child in node.get("inner", []):
        yield from _with_parents(child, node)


def _unparen(node):
    while node.get("kind") == "ParenExpr" and len(node.get("inner", [])) == 1:
        node = node["inner"][0]
    return node


def _reference(node):
    node = _unparen(node)
    if node.get("kind") == "DeclRefExpr":
        return node.get("referencedDecl", {}).get("id")
    return None


def _parent_outside_parens(node, parents):
    parent = parents[id(node)]
    while parent and parent.get("kind") == "ParenExpr":
        parent = parents[id(parent)]
    return parent or {}


def _discarded_parameter_value(ref, parent, parents):
    """Recognize only a direct, nonvolatile parameter value discarded to void."""
    conversion = parent
    if (parent.get("kind") == "ImplicitCastExpr"
            and parent.get("castKind") == "LValueToRValue"):
        conversion = _parent_outside_parens(parent, parents)
    if (conversion.get("kind") != "CStyleCastExpr"
            or conversion.get("castKind") != "ToVoid"
            or conversion.get("type", {}).get("qualType") != "void"):
        return False
    typ = ref.get("referencedDecl", {}).get("type", {})
    spelling = typ.get("qualType")
    canonical = typ.get("desugaredQualType", spelling)
    return all(isinstance(name, str) and name
               and not re.search(r"\b(?:volatile|__volatile__?|_Atomic)\b", name)
               for name in (spelling, canonical))


def _argument_facts(argument, index):
    """Describe the argument and its references without inferring callee effects."""
    expression = argument
    while expression.get("kind") in {"ParenExpr", "ImplicitCastExpr"}:
        children = expression.get("inner", [])
        if len(children) != 1:
            break
        expression = children[0]
    references = []
    for node, _ in _with_parents(argument):
        if node.get("kind") == "DeclRefExpr":
            declaration = node.get("referencedDecl", {})
            references.append({"name": declaration.get("name"),
                               "kind": declaration.get("kind"), "range": extent(node)})
    return {"argumentIndex": index, "sourceRange": extent(argument),
            "compilerType": argument.get("type", {}),
            "expressionKind": expression.get("kind"),
            "stringLiteral": expression.get("value") if expression.get("kind") == "StringLiteral" else None,
            "references": references}


def associate_external_bindings(calls, observation):
    """Candidates by observed executable import name, not per-call execution proof."""
    by_symbol = defaultdict(list)
    if observation.get("status") == "observed" and observation.get("returnCode") == 0:
        for binding in observation.get("observedExecutableBindings", []):
            if binding.get("providerPath") and binding.get("providerDigest"):
                by_symbol[binding["symbol"]].append(binding)
    return [
        {**call, "observedProviderCandidates": matches,
         "callSiteBindingProved": False, "effectProofComplete": False,
         "reasonCode": ("EXTERNAL_CALL_EFFECT_CONTRACT_REQUIRED" if len(matches) == 1 else
                        "EXTERNAL_CALL_PROVIDER_UNRESOLVED_OR_AMBIGUOUS")}
        for call in calls
        for matches in [by_symbol[(call.get("target") or {}).get("name")]]
    ]


def audit_local_object_uses(ast, inventory, call_closure):
    """Classify a finite syntactic domain without asserting runtime isolation."""
    reachable = set(call_closure["reachableFunctions"])
    definitions = {(tuple(f["sourceRange"]), f["symbol"]["name"], f["symbol"]["type"]):
                   f["functionIdentity"] for f in inventory["functions"]
                   if f["functionIdentity"] in reachable and f["sourceRange"] is not None}
    bodies = {}
    params = {}
    for node in ast.get("inner", []):
        if node.get("kind") != "FunctionDecl" or extent(node) is None:
            continue
        declared = symbol(node)
        key = (tuple(extent(node)), declared["name"], declared["type"])
        fid = definitions.get(key)
        if fid is None:
            continue
        children = node.get("inner", [])
        matches = [n for n in children if n.get("kind") == "CompoundStmt"]
        if len(matches) == 1:
            bodies[fid] = list(_with_parents(matches[0]))
            params[fid] = [n for n in children if n.get("kind") == "ParmVarDecl"]

    edges = defaultdict(list)
    for edge in call_closure["calls"]:
        edges[edge["caller"]].append(edge)

    records = []
    external_calls = []
    unresolved = []
    for fid in sorted(reachable):
        pairs = bodies.get(fid, [])
        calls = [node for node, _ in pairs if node.get("kind") == "CallExpr"]
        recorded = sorted(edges[fid], key=lambda edge: edge["callSite"]["ordinal"])
        if fid not in bodies or [extent(call) for call in calls] != [
                edge["callSite"]["sourceRange"] for edge in recorded]:
            unresolved.append(fid)
            continue
        parents = {id(node): parent for node, parent in pairs}
        locals_by_id = {node["id"]: node for node, _ in pairs
                        if node.get("kind") == "VarDecl" and node.get("id")
                        and node.get("storageClass") in (None, "auto", "register")
                        and not node.get("tls")}
        references = defaultdict(list)
        for node, _ in pairs:
            if node.get("kind") == "DeclRefExpr":
                references[_reference(node)].append(node)

        for call, edge in zip(calls, recorded):
            arguments = call.get("inner", [])[1:]
            if edge["callee"] is None:
                site = edge["callSite"]
                external_calls.append({
                    "caller": fid, "callOrdinal": site["ordinal"],
                    "callRange": extent(call), "target": site["target"],
                    "arguments": [_argument_facts(arg, index)
                                  for index, arg in enumerate(arguments)],
                })
            for index, expression in enumerate(arguments):
                argument = _unparen(expression)
                children = argument.get("inner", [])
                if argument.get("kind") != "UnaryOperator" or argument.get("opcode") != "&" or len(children) != 1:
                    continue
                local_id = _reference(children[0])
                if local_id not in locals_by_id:
                    continue
                callee = edge["callee"]
                parameter_list = params.get(callee, [])
                parameter_id = parameter_list[index].get("id") if index < len(parameter_list) else None
                other_uses = [
                    {"range": extent(ref), "parentKind": parent.get("kind")}
                    for ref in references[local_id]
                    if ref is not _unparen(children[0])
                    for parent in [_parent_outside_parens(ref, parents)]
                    if parent.get("kind") != "ImplicitCastExpr" or parent.get("castKind") != "LValueToRValue"
                ]
                parameter_uses = []
                if parameter_id is not None:
                    callee_parents = {id(node): parent for node, parent in bodies[callee]}
                    for ref, _ in bodies[callee]:
                        if ref.get("kind") != "DeclRefExpr" or _reference(ref) != parameter_id:
                            continue
                        load = _parent_outside_parens(ref, callee_parents)
                        deref = _parent_outside_parens(load, callee_parents) if load else {}
                        use = _parent_outside_parens(deref, callee_parents) if deref else {}
                        read = (load.get("castKind") == "LValueToRValue"
                                and deref.get("kind") == "UnaryOperator" and deref.get("opcode") == "*"
                                and use.get("castKind") == "LValueToRValue")
                        parameter_uses.append({
                            "range": extent(ref),
                            "directDereferenceRead": read,
                            "discardedParameterValue": _discarded_parameter_value(
                                ref, load, callee_parents),
                        })
                records.append({
                    "caller": fid, "callee": callee,
                    "callOrdinal": edge["callSite"]["ordinal"], "callRange": extent(call),
                    "argumentIndex": index, "localDeclarationRange": extent(locals_by_id[local_id]),
                    "otherLocalUses": other_uses, "parameterUses": parameter_uses,
                    "matchesDirectReadPattern": (
                        parameter_id is not None and extent(call) is not None
                        and extent(locals_by_id[local_id]) is not None and not other_uses
                        and any(use["directDereferenceRead"] for use in parameter_uses)
                        and all(use["range"] is not None and (
                            use["directDereferenceRead"] or use["discardedParameterValue"]
                        ) for use in parameter_uses)
                    ),
                })
    return {"schemaVersion": "riscv2x86.compiler-local-object-uses.v1",
            "inventoryIdentity": inventory["inventoryIdentity"],
            "callClosureIdentity": call_closure["closureIdentity"],
            "unmatchedFunctionIdentities": unresolved,
            "directLocalAddressArguments": records,
            "externalOrUnresolvedCalls": external_calls,
            "semanticApproval": False}
