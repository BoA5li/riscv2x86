"""Replay the compiler-facing portion of an approved Phase 6 lowering."""
from .l2_effect_proof import identity

FIELD = "compilerInterfaceContract"
DRAFT = "compilerInterfaceDraft"
SCHEMA = "riscv2x86.compiler-interface-contract.v1"


STATIC_PATTERNS = frozenset({"scalar", "branch", "jump", "asm_goto", "memory_load",
                             "memory_store", "atomic", "composite"})


def stage(source, target, renderer, approval, fragment):
    """Use the same static profile boundary as the interface validator."""
    from .l2_semantic_profile import profile_from_source_model, bind_approved_functional_profile
    operand_free = not (fragment.inputs or fragment.outputs or fragment.hasAsmGoto
                        or fragment.hasExternalControlFlow)
    if operand_free:
        profile = profile_from_source_model(fragment.id, source)
        if bind_approved_functional_profile(profile, approval).pattern_kind.value not in STATIC_PATTERNS:
            return
    require(getattr(fragment, "compilerFragmentAuthority", None), "authority-missing")
    approval[DRAFT] = export(source, target, renderer, approval, fragment)


def _visibility(contract, approval, replacement):
    """Reconstruct the compiler-visible statement from the bound GNU recipe."""
    from .phase6f_renderer import GnuAsmNode, _serialize_asm
    from .translate import _approval_digest
    template = contract.get("visibilityTemplate")
    require(approval.get("proofStatus") == "approved"
            and approval.get("replacementKind") == "gnu_inline_asm"
            and isinstance(template, str) and template.strip()
            and contract["gnuOutputs"] == contract["gnuInputs"] == []
            and contract["source"] == contract["target"] == []
            and contract["labels"] == [] and contract["structured"] is False,
            "visibility-recipe")
    flags = [contract[k] for k in ("preserveVolatile", "preserveCc", "preserveMemory")]
    require(all(type(v) is bool for v in flags) and flags[0] is contract["volatile"],
            "visibility-flags")
    clobbers = tuple(k for k, present in zip(("cc", "memory"), flags[1:]) if present)
    require(sorted(clobbers) == contract["sourceClobbers"], "visibility-clobbers")
    node = GnuAsmNode(template, flags[0], (), (), clobbers)
    require(_serialize_asm(node, is_goto=False) == replacement
            and _approval_digest(replacement) == approval["replacementDigest"],
            "visibility-replacement")


def export(source, target, renderer, approval, fragment):
    """Capture typed bindings before any runtime observation planning."""
    recipe = renderer.contracts_by_plan_id[approval["planId"]].payload
    shell = source.shell
    rows = [{
        "index": op.source_operand_index, "access": op.access.value,
        "early": op.early_clobber, "tie": op.tied_to_source_operand_index,
        "width": op.width_bits, "sign": op.signedness.value,
        "expression": renderer.operand_bindings.get(op.source_operand_index),
    } for op in source.operands.operands]
    constraints = [{
        "index": op.source_operand_index, "access": op.role.value,
        "early": op.early_clobber, "tie": op.tied_to_source_operand_index,
        "width": op.required_width_bits,
        "sign": op.required_signedness.value if op.required_signedness else None,
        "gnu": op.gnu_constraint_body or "",
        "classes": sorted(c.value for c in op.allowed_classes),
    } for op in target.operand_constraints]
    body = dict(schemaVersion=SCHEMA, source=rows, target=constraints,
                gnuOutputs=list(recipe.output_operand_indexes) if hasattr(recipe, "output_operand_indexes") else None,
                gnuInputs=list(recipe.input_operand_indexes) if hasattr(recipe, "input_operand_indexes") else None,
                sourceClobbers=sorted(fragment.clobbers),
                complete=source.operands.complete,
                authority=(fragment.compilerFragmentAuthority or {}).get("authorityIdentity"),
                volatile=shell.is_volatile, memory=shell.has_memory_clobber,
                cc=shell.has_cc_clobber, preserveVolatile=target.preserve_volatile,
                preserveMemory=target.memory_constraint.requires_memory_clobber,
                preserveCc=target.preserve_cc_clobber,
                structured=any(x is not None for x in (
                    target.c_expression_constraint, target.c_builtin_constraint,
                    target.structured_control_flow_contract, target.x86_atomic_contract,
                    target.lrsc_sequence_contract)),
                control=target.control_flow_constraint.preserve_control_flow,
                labels=[[x.label, x.target_continuation_id]
                        for x in getattr(recipe, "label_bindings", ())],
                fallthrough=shell.asm_goto_fallthrough_continuation_id,
                binding=_binding(approval))
    if not rows and not (getattr(fragment, "hasAsmGoto", False)
                         or getattr(fragment, "hasExternalControlFlow", False)):
        from .phase6f_renderer import GnuInlineAsmRecipe
        require(isinstance(recipe, GnuInlineAsmRecipe)
                and not recipe.memory_dereference_operand_indexes and not recipe.register_clobbers
                and not fragment.inputs and not fragment.outputs, "visibility-recipe")
        body["visibilityTemplate"] = recipe.template
    from .rvc_interface import restricted
    if restricted(fragment):
        require(not any(op.requires_fixed_register for op in target.operand_constraints)
                and not recipe.memory_dereference_operand_indexes and not recipe.register_clobbers,
                "rvc-register-identity")
        body["rvcTemplate"] = recipe.template
        for row in rows:
            if row["access"] == "address" and row["index"] == 1 and fragment.rawAsmText.startswith(
                    ("c.lw ", "c.ld ", "c.sw ", "c.sd ")):
                # An address in a GNU register is read as a C pointer input.
                row["semanticAccess"] = row["access"]
                row["access"] = "input"
    if any((o.get("compilerFixedRegister") if isinstance(o, dict) else getattr(o, "compilerFixedRegister", ""))
           for o in (*fragment.outputs, *fragment.inputs)):
        from dataclasses import asdict
        from .local_gpr import mapping
        body["localRegister"] = mapping(asdict(fragment), body, approval)
    # A separate AMO address register is a semantic address and a GNU input.
    # Archive the compiler/decoder join, never infer this from a pointer spelling.
    atom = getattr(source, "atomic", None)
    if getattr(atom, "present", False) and any(r["access"] == "address" for r in rows):
        from .atomic_memory_binding import model_binding_reason
        for item in source.operands.operands:
            link = getattr(getattr(item, "address", None), "memory_access_binding", None)
            if link is not None and link["memoryOperandIndex"] != link["addressOperandIndex"]:
                require("atomicAddressBinding" not in body and not model_binding_reason(
                    item, source.operands.operands, atom, fragment.id), "atomic-address-binding")
                body["atomicAddressBinding"] = link
    # The approval receives its serialized facts later. Pin the source-model
    # proof independently, without rewriting the semantic shell operand modes.
    if (getattr(getattr(getattr(source, "operation", None), "kind", None), "value", None)
            in {"load", "store"} and "rvcTemplate" not in body
            and any(row["access"] == "address" for row in rows)):
        from .l2_memory_object import memory_proof_facts_from_source_model
        facts = memory_proof_facts_from_source_model(fragment.id, source)
        if facts is not None:
            body["memoryAddressProofIdentity"] = facts.facts_identity
    frame = getattr(target, "virtual_private_frame_constraint", None)
    if frame is not None:
        from .l2_private_frame import capture
        body["privateFrame"] = capture(source.stack_frame, frame, recipe)
    return dict(body, contractIdentity=identity(body))


def _binding(approval):
    return {k: approval[k] for k in (
        "sourceFragmentId", "sourceModelId", "planId", "constraintsId",
        "rendererContractId", "sourceSliceDigest", "replacementDigest")}


def require(condition, code):
    if not condition:
        raise ValueError("l2.interface." + code)


def _validate_contract(raw, approval):
    if not isinstance(raw, dict):
        raise ValueError("l2.interface.contract-schema-mismatch")
    contract = dict(raw)
    key = contract.pop("contractIdentity", None)
    require(contract.get("schemaVersion") == SCHEMA, "contract-schema-mismatch")
    require(identity(contract) == key, "contract-identity-mismatch")
    binding = contract.get("binding")
    try:
        expected = _binding(approval)
    except KeyError as exc:
        raise ValueError("l2.interface.binding-incomplete") from exc
    require(isinstance(binding, dict) and all(
        isinstance(row.get(k), str) and row[k].strip()
        for row in (binding, expected) for k in expected), "binding-incomplete")
    require(binding["sourceSliceDigest"] == expected["sourceSliceDigest"],
            "source-slice-binding-mismatch")
    require(binding["replacementDigest"] == expected["replacementDigest"],
            "replacement-binding-mismatch")
    require(binding == expected, "approval-binding-mismatch")
    require(approval.get("shellSemanticsPreserved") is True, "shell-not-preserved")
    return contract, key


def finalize(approval, fragment, source_text, replacement):
    """Consume only Phase 6 drafts. Never re-sign a report during replay."""
    from .translate import _approval_digest
    result = dict(approval)
    require(FIELD not in result, "already-finalized")
    if DRAFT in result:
        contract, _ = _validate_contract(result.pop(DRAFT), approval)
        require(approval["sourceFragmentId"] == fragment.id, "approval-binding-mismatch")
        require(isinstance(source_text, str) and source_text.strip()
                and approval["sourceSliceDigest"] == _approval_digest(fragment.rawAsmText),
                "source-slice-binding-mismatch")
        require(approval["replacementDigest"] == _approval_digest(replacement),
                "replacement-binding-mismatch")
        require(contract["authority"] and contract["authority"] ==
                fragment.compilerFragmentAuthority.get("authorityIdentity"), "authority-mismatch")
        if "rvcMapping" in contract:
            from dataclasses import asdict
            from .rvc_interface import check_slice
            check_slice(asdict(fragment), source_text)
        result["sourceSliceDigest"] = _approval_digest(source_text)
        contract["binding"] = _binding(result)
        result[FIELD] = dict(contract, contractIdentity=identity(contract))
    else:
        result["sourceSliceDigest"] = _approval_digest(source_text)
    return result


def finalize_finding(approval, fragment, source_text, replacement):
    """A rejected draft is diagnostic evidence only, never a usable contract."""
    try:
        return finalize(approval, fragment, source_text, replacement)
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        if DRAFT not in approval and FIELD not in approval:
            raise
        result = dict(approval)
        result.pop(DRAFT, None)
        result.pop(FIELD, None)
        result["interfaceDiagnostic"] = (str(exc) if str(exc).startswith("l2.interface.")
                                         else "l2.interface.evidence-invalid")
        return result


def _indexed(rows, count):
    require(isinstance(rows, list) and len(rows) == count and
            all(type(row["index"]) is int for row in rows), "operand-count")
    result = {row["index"]: row for row in rows}
    require(set(result) == set(range(count)), "operand-index")
    return result


def _expression_operands(fragment, authority, candidate):
    """Consume only a v2 closure already rebuilt from compiler facts.

    An address node witnesses lvalue evaluation, never object bounds or
    runtime memory equivalence. Those obligations stay with the lowering.
    """
    from .compiler_expression_evaluation import literal_operand_value
    evaluation = candidate["expressionEvaluation"]
    original = candidate["expressionClosureInputs"]["fragment"]
    operands = fragment["outputs"] + fragment["inputs"]
    require(evaluation["sourceDigest"] == authority["sourceDigest"]
            and evaluation["functionIdentity"] == authority["functionIdentity"]
            and evaluation["candidateIdentity"] == candidate["candidateIdentity"]
            and evaluation["fragmentId"] == original["id"] == fragment["id"]
            and evaluation["complete"] is True, "expression-scope")
    rows = evaluation["bindings"]
    joined = evaluation["expressionJoin"]["operands"]
    carriers = candidate["operandCarriers"]
    require(all(len(items) == len(operands) for items in
                (rows, joined, carriers, candidate["operandBindings"]))
            and len(original["outputs"]) == len(fragment["outputs"])
            and len(original["inputs"]) == len(fragment["inputs"]), "expression-arity")
    recorded = original["outputs"] + original["inputs"]
    for i, op in enumerate(operands):
        ev, ast, carrier = rows[i], joined[i], carriers[i]
        binding = candidate["operandBindings"][i]
        require(all(type(x["operandIndex"]) is int and x["operandIndex"] == i
                    for x in (binding, ev, ast, carrier)), "expression-index")
        require(recorded[i]["exprText"] == op["exprText"]
                and ev["sourceConstraint"] == op["constraint"]
                and ast["compilerType"] == op["compilerType"]
                and ev["access"] == binding["access"]
                and ev["evaluationCount"] == 1 and ev["sideEffectFree"] is True
                and ev["declarationIdentity"] == binding["declarationIdentity"],
                "expression-source-binding")
        if binding["declarationIdentity"]:
            continue
        require(carrier.get("schemaVersion") == "riscv2x86.compiler-expression-carrier.v1"
                and carrier["evaluationBindingIdentity"] == ev["bindingIdentity"]
                and carrier["expressionIdentity"] == ev["expressionIdentity"] == ast["expressionIdentity"]
                and carrier["valueNodeIdentity"] == binding["valueNodeIdentity"],
                "expression-identity-mismatch")
        if ev["role"] == "scalar_value" and ev["sourceConstraint"] in {"i", "n"}:
            require(carrier["carrierKind"] == "integer"
                    and type(carrier.get("constantValue")) is int
                    and carrier["constantValue"] == literal_operand_value(ev, ast)
                    and binding["valueNodeIdentity"] == ev["valueNodes"][0]["valueNodeIdentity"],
                    "literal-binding")
        elif ev["role"] == "address_value":
            from .compiler_fragment_closure import array_decay_node
            pointer = array_decay_node(ev, ast)
            require(carrier["carrierKind"] == "pointer"
                    and binding["valueNodeIdentity"] == pointer["valueNodeIdentity"],
                    "pointer-decay-binding")
        elif ev["role"] == "memory_lvalue":
            address = ev["addressNode"]
            require(carrier["carrierKind"] == "memory_lvalue"
                    and address["valueKind"] == "lvalue_address"
                    and address["phase"] == "address"
                    and binding["valueNodeIdentity"] == address["valueNodeIdentity"]
                    and ast["expression"]["valueCategory"] == "lvalue",
                    "memory-address-binding")
        else:
            require(False, "declaration-binding-missing")


def _compiler_bindings(fragment, digest):
    from .compiler_fragment_closure import EXPRESSION_CLOSED_SCHEMA, validate_closed_compiler_fragment_candidate
    authority = dict(fragment["compilerFragmentAuthority"])
    join = fragment["compilerFragmentJoin"]
    candidate = authority["candidate"]
    require(authority.pop("authorityIdentity") == identity(authority)
            and authority["sourceDigest"] == digest
            and authority["fragmentId"] == fragment["id"] == join["fragmentId"]
            and join["disposition"] == "matched"
            and join["candidateIdentity"] == candidate["candidateIdentity"]
            == candidate["closureProvenance"]["compilerCandidateIdentity"]
            and join["closureIdentity"] == candidate["closureIdentity"]
            and candidate["closureProvenance"]["frontendFragmentIdentity"] == fragment["id"],
            "compiler-binding")
    try:
        validate_closed_compiler_fragment_candidate(candidate)
    except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        raise ValueError("l2.interface.compiler-closure-invalid") from exc
    if candidate["schemaVersion"] == EXPRESSION_CLOSED_SCHEMA:
        _expression_operands(fragment, authority, candidate)
    else:
        require(all(x.get("declarationIdentity") for x in candidate["operandBindings"]),
                "declaration-binding-missing")
    return candidate["operandBindings"]


def _atomic_input(fragment, contract, approval, digest, bindings, source):
    from .atomic_memory_binding import validate_binding
    from .l2_atomic_authority import validate_atomic_proof_facts
    require(approval.get("l2PatternKind") == "atomic", "atomic-pattern")
    link = validate_binding(contract.get("atomicAddressBinding"))
    atom, _ = validate_atomic_proof_facts(approval["l2AtomicProofFacts"], approval, fragment["id"])
    i, m = link["addressOperandIndex"], link["memoryOperandIndex"]
    authority = fragment["compilerFragmentAuthority"]
    require(digest and link["sourceDigest"] == digest and link["fragmentId"] == fragment["id"]
            and link["compilerAuthorityIdentity"] == authority["authorityIdentity"]
            and link["authorityIdentity"] == atom["authority_identity"]
            and link["memoryObjectIdentity"] == atom["memory_object_identity"]
            and i == atom["address_operand_index"] and m < len(fragment["outputs"]) <= i < len(bindings)
            and source[i]["access"] == "address" and source[m]["access"] == "read_write"
            and source[m]["width"] == link["widthBits"] == atom["width_bits"]
            and bindings[i]["valueNodeIdentity"] == link["addressValueNodeIdentity"]
            and bindings[m]["valueNodeIdentity"] == link["memoryAddressValueNodeIdentity"],
            "atomic-address-binding")
    require(authority["candidate"]["operandCarriers"][i]["carrierKind"] == "pointer"
            and bindings[i]["access"] == "input" and bindings[m]["access"] == "read_write",
            "atomic-carrier")
    ev = authority["candidate"]["expressionEvaluation"]["bindings"][m]
    require(ev["role"] == "memory_lvalue" and ev["bindingIdentity"] == link["evaluationBindingIdentity"]
            and ev["expressionIdentity"] == link["memoryExpressionIdentity"], "atomic-expression")
    return i


def _memory_input(fragment, contract, approval, bindings, source, target):
    """Join the ordinary address to a GNU input only for this proven access."""
    from .l2_memory_object import memory_proof_facts_from_dict
    raw = approval.get("l2MemoryProofFacts")
    require(isinstance(raw, dict), "memory-address-proof")
    try:
        facts = memory_proof_facts_from_dict(raw)
    except (TypeError, ValueError, KeyError) as exc:
        raise ValueError("l2.interface.memory-address-proof") from exc
    require(facts.complete and facts.non_atomic
            and approval.get("proofStatus") == "approved"
            and approval.get("architectureSemanticsPreserved") is True
            and contract.get("memoryAddressProofIdentity") == facts.facts_identity
            and facts.fragment_id == fragment["id"] == approval.get("sourceFragmentId")
            and approval.get("l2PatternKind") == "memory_" + facts.access_kind
            and not any(k in contract for k in ("atomicAddressBinding", "rvcMapping", "privateFrame")),
            "memory-address-proof")
    i, v = facts.address_operand_index, facts.value_operand_index
    require([j for j, row in source.items() if row["access"] == "address"] == [i]
            and i != v and v in source and i >= len(fragment["outputs"])
            and source[v]["access"] == ("output" if facts.access_kind == "load" else "input")
            and facts.matches_value_width(source[v]["width"])
            and i in contract["gnuInputs"] and i in target
            and target[i]["access"] == "input" and "general_register" in target[i]["classes"]
            and bindings[i]["access"] == "input" and bindings[i]["valueNodeIdentity"]
            and bindings[i]["widthBits"] == source[i]["width"] == 64,
            "memory-address-binding")
    return i


def check_operands(fragment, contract, bindings=None, *, approval=None, replacement=None, digest=None):
    from . import rvc_interface
    if digest is not None:
        bindings = _compiler_bindings(fragment, digest)
    else:
        # Standalone row checks lack the authoritative v2 closure.
        require(bindings is not None and all(b.get("declarationIdentity") for b in bindings),
                "declaration-binding-missing")
    outputs, inputs = fragment["outputs"], fragment["inputs"]
    operands = outputs + inputs
    if "localRegister" in contract or any(o.get("compilerFixedRegister") for o in operands):
        from .local_gpr import checked
        checked(fragment, approval or {})
    relations = rvc_interface.source_relation(fragment)
    if (relations.get("registerMappingProofRequired") or "rvcMapping" in contract
            or "rvcInspection" in (fragment.get("compilerFragmentAuthority") or {})):
        require(digest is not None and contract.get("rvcMapping")
                and contract["rvcMapping"] == rvc_interface.mapping(fragment, contract, approval, replacement),
                "rvc-mapping")
    count = len(operands)
    source = _indexed(contract["source"], count)
    target = _indexed(contract["target"], count) if contract["target"] else {}
    from . import l2_private_frame
    if "privateFrame" in contract or l2_private_frame.applies(approval or {}):
        l2_private_frame.check(contract, approval or {}, source, replacement)
    else:
        require(not count or target or contract.get("structured") is True, "target-missing")
    if contract["gnuOutputs"] is not None:
        require(sorted(contract["gnuOutputs"]) == list(range(len(outputs)))
                and sorted(contract["gnuInputs"]) == list(range(len(outputs), count))
                and len(target) == count, "renderer-operand-coverage")
    require(len(bindings) == count and contract["complete"] is True, "operand-incomplete")
    atomic_input = None
    if "atomicAddressBinding" in contract or (
            (approval or {}).get("l2PatternKind") == "atomic"
            and any(row["access"] == "address" for row in source.values())):
        atomic_input = _atomic_input(fragment, contract, approval or {}, digest, bindings, source)
    memory_input = None
    if ("memoryAddressProofIdentity" in contract or (
            (approval or {}).get("l2PatternKind") in {"memory_load", "memory_store"}
            and any(row["access"] == "address" for row in source.values()))):
        require(digest is not None, "memory-address-authority")
        memory_input = _memory_input(fragment, contract, approval or {}, bindings, source, target)
    for i, (operand, relation, binding) in enumerate(zip(operands, relations["operands"], bindings)):
        op = source[i]
        require(binding["complete"] is True and type(binding["operandIndex"]) is int
                and binding["operandIndex"] == i and binding["valueNodeIdentity"],
                "operand-identity")
        # Renderer bindings are source spellings. A changed spelling needs
        # independent conversion evidence; matching values alone cannot prove it.
        require(isinstance(operand.get("exprText"), str) and operand["exprText"].strip()
                and isinstance(op.get("expression"), str)
                and operand["exprText"].strip() == op["expression"].strip(),
                "expression-text-mismatch")
        gnu_access = "input" if i in (atomic_input, memory_input) else op["access"]
        require(binding["access"] == relation["access"] == gnu_access
                and relation["earlyClobber"] == op["early"]
                and relation["matchingOutput"] == op["tie"], "operand-relation")
        if operand.get("compilerType"):
            from .compiler_operand_type import compiler_operand_type_from_dict
            typed = compiler_operand_type_from_dict(operand["compilerType"])
            require((i != memory_input or typed.is_pointer) and typed.side_effect_free and typed.width_bits == binding["widthBits"]
                    and (not typed.is_integer or typed.is_signed == (binding["signedness"] == "signed"))
                    and (i >= len(outputs) or typed.modifiable_lvalue), "compiler-type")
        width, sign = binding["widthBits"], binding["signedness"]
        require(type(width) is int and width > 0 and sign in ("signed", "unsigned")
                and op["width"] == width and op["sign"] in (sign, "signless"),
                "operand-type")
        if target:
            dest = target[i]
            require(dest["classes"] and dest["access"] == gnu_access
                    and dest["width"] in (None, width)
                    and dest["sign"] in (None, "signless", sign)
                    and (not op["early"] or dest["early"] is True)
                    and dest["tie"] == op["tie"],
                    "target-constraint")


def check_control(fragment, contract):
    if fragment.get("hasAsmGoto") or fragment.get("gotoLabels"):
        edges = [[e["cLabel"], e["targetContinuationId"]] for e in fragment["gotoEdges"]]
        fall = fragment["asmGotoFallthroughContinuationId"]
        successors = fragment["asmGotoSuccessorContinuationIds"]
        require(fragment["asmGotoControlFlowComplete"] is True and edges and fall
                and all(label and dest and dest != fall for label, dest in edges)
                and sorted(fragment["gotoLabels"]) == sorted(label for label, _ in edges)
                and sorted(edges) == sorted(contract["labels"])
                and fall == contract["fallthrough"]
                and sorted(successors) == sorted({fall, *(dest for _, dest in edges)}),
                "continuation-binding")
    elif fragment.get("hasExternalControlFlow"):
        require(contract["control"] is True, "external-control")


def check_proof(contract, shell):
    source = contract["source"]
    require(all("semanticAccess" not in x or ("rvcMapping" in contract
                and x["semanticAccess"] == "address" and x["access"] == "input"
                and x["index"] == 1) for x in source), "address-mode")
    modes = sorted(f"{x['index']}:{x.get('semanticAccess', x['access'])}" for x in source)
    ties = sorted(f"{x['index']}:{x['tie']}" for x in source if x["tie"] is not None)
    early = sorted(x["index"] for x in source if x["early"])
    targets = sorted(f"{x['index']}:{','.join(x['classes'])}:{x['gnu']}"
                     for x in contract["target"])
    require(modes == list(shell.operand_modes) and ties == list(shell.tied_operands)
            and early == list(shell.early_clobbers) and targets == list(shell.constraints),
            "operand-proof-mismatch")


def replay(fragment, approval, digest, shell, *, replacement=None):
    require(DRAFT not in approval, "unfinalized-contract")
    contract, key = _validate_contract(approval.get(FIELD), approval)
    require(contract["authority"] and contract["authority"] == fragment["compilerFragmentAuthority"]["authorityIdentity"],
            "authority-mismatch")
    check_proof(contract, shell)
    check_operands(fragment, contract, digest=digest, approval=approval, replacement=replacement)
    check_control(fragment, contract)
    if "visibilityTemplate" in contract or not (fragment["outputs"] or fragment["inputs"]
            or fragment.get("hasAsmGoto") or fragment.get("hasExternalControlFlow")):
        require(fragment["inputs"] == fragment["outputs"] == []
                and not fragment.get("hasAsmGoto") and not fragment.get("hasExternalControlFlow")
                and not fragment.get("gotoLabels"), "visibility-shape")
        _visibility(contract, approval, replacement)
    require(sorted(fragment["clobbers"]) == contract["sourceClobbers"], "clobbers")
    for name, present in (("volatile", fragment["isVolatile"]),
                          ("memory", "memory" in fragment["clobbers"]),
                          ("cc", "cc" in fragment["clobbers"])):
        require(contract[name] is present and
                (not present or contract["preserve" + name.title()] is True
                 or (name in {"memory", "volatile"} and approval.get("atomicBuiltinCompilerBarrierShell") is True
                     and approval.get("atomicBuiltinShell"))),
                name + "-preservation")
    return key
