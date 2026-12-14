from .phase6c_constraints import TargetOperandClass, TargetOperandRole
from .phase6d_common import PreservationConclusion, SemanticProofReasonCode, finalize, reject
def prove(r):
    c,s,cc=r.constraints,r.source_model,r.compiler_capabilities
    contract = c.structured_control_flow_contract
    if contract is None or not c.control_flow_constraint.preserve_control_flow:return reject(r,SemanticProofReasonCode.CONTROL_FLOW_UNPRESERVED)
    if (contract.has_exception_or_trap_edge or s.operation.may_trap is not False or
            s.control_flow.has_unknown_target or
            s.control_flow.has_indirect_control_flow is not False):
        return reject(r,SemanticProofReasonCode.CONTROL_FLOW_UNPRESERVED)
    if not s.control_flow.has_asm_goto:
        successors = {item.source_successor_address for item in contract.continuations}
        if (not successors or
                any(item not in {x.target_continuation_id for x in contract.continuations}
                    for item in contract.fallthrough_continuations)):
            return reject(r,SemanticProofReasonCode.CONTROL_FLOW_UNPRESERVED)
    if s.control_flow.has_asm_goto and (not cc.supports_asm_goto or not c.control_flow_constraint.preserve_asm_goto):return reject(r,SemanticProofReasonCode.CONTROL_FLOW_UNPRESERVED)
    if s.control_flow.has_asm_goto and {item.label for item in contract.asm_goto_labels} != set(s.shell.goto_labels):
        return reject(r,SemanticProofReasonCode.CONTROL_FLOW_UNPRESERVED)
    if s.control_flow.has_asm_goto:
        # Prove the concrete, registered zero/nonzero branch family.  All
        # facts below originated in SourceSemanticModel/6C constraints; this
        # gate deliberately does not read asm, CFG text, or renderer text.
        from .asm_goto_region import PREDICATE_CONTRACTS as semantic_ids, predicate_operand_indexes
        kind = s.control_flow.asm_goto_condition_kind
        index = s.control_flow.asm_goto_condition_operand_index
        authority = s.control_flow.asm_goto_authority
        indexes = predicate_operand_indexes(authority) if authority is not None else ()
        expected_binding = None if index is None else f"asm-goto:{kind}:operand:{index}"
        if (authority is None or not authority.complete or
                not authority.predicate_region_identity or
                not authority.machine_continuation_join_identity or
                contract.asm_goto_authority != authority or
                kind not in semantic_ids or index is None or
                s.control_flow.has_multiple_exits or
                s.control_flow.has_non_local_control_dependency or
                s.control_flow.has_call or s.control_flow.has_return is not False or
                s.control_flow.has_tail_call is not False or
                s.control_flow.has_indirect_control_flow is not False or
                contract.state_merge_requirements or
                contract.semantic_contract_id != semantic_ids[kind] or
                r.candidate_plan.metadata.get("renderer_semantic_contract_id") != semantic_ids[kind] or
                contract.branch_condition_binding_id != expected_binding or
                len(contract.asm_goto_labels) != 1 or
                len(contract.fallthrough_continuations) != 1 or
                contract.asm_goto_fallthrough_continuation_id != contract.fallthrough_continuations[0] or
                set(contract.asm_goto_successor_continuation_ids) !=
                    ({contract.fallthrough_continuations[0]} |
                     {item.target_continuation_id for item in contract.asm_goto_labels}) or
                set(s.control_flow.asm_goto_successor_continuation_ids) !=
                    set(contract.asm_goto_successor_continuation_ids) or
                s.control_flow.asm_goto_fallthrough_continuation_id !=
                    contract.asm_goto_fallthrough_continuation_id or
                any(item.source_continuation_id != item.target_continuation_id
                    for item in contract.asm_goto_labels) or
                authority.lhs_binding != f"operand:{index}" or
                not indexes or indexes[0] != index or
                authority.taken_label_identity != contract.asm_goto_labels[0].label or
                authority.taken_successor_block !=
                    contract.asm_goto_labels[0].target_continuation_id or
                authority.fallthrough_successor_block !=
                    contract.fallthrough_continuations[0] or
                {authority.taken_successor_block,
                 authority.fallthrough_successor_block} !=
                    set(contract.asm_goto_successor_continuation_ids) or
                authority.goto_outputs or
                authority.clobbers != tuple(sorted(set(s.shell.normalized_clobbers))) or
                authority.memory_effect != ("compiler_barrier" if
                    s.shell.has_memory_clobber else "none") or
                c.memory_constraint.requires_memory_clobber !=
                    s.shell.has_memory_clobber or
                c.memory_constraint.requires_compiler_barrier !=
                    s.shell.has_memory_clobber or
                not c.preserve_cc_clobber or
                c.preserve_volatile != s.shell.is_volatile):
            return reject(r, SemanticProofReasonCode.CONTROL_FLOW_UNPRESERVED)
        source_operands = {item.source_operand_index: item for item in s.operands.operands}
        target_operands = tuple(c.operand_constraints)
        if (tuple(item.source_operand_index for item in target_operands) != indexes
                or set(source_operands) != set(indexes)
                or len({item.required_width_bits for item in target_operands}) != 1
                or any(item.role is not TargetOperandRole.INPUT
                       or item.allowed_classes != frozenset({TargetOperandClass.GENERAL_REGISTER})
                       or item.required_width_bits not in {32, 64}
                       or item.required_width_bits != source_operands[item.source_operand_index].width_bits
                       or item.required_signedness != source_operands[item.source_operand_index].signedness
                       or item.early_clobber or item.requires_fixed_register
                       or item.tied_to_source_operand_index is not None
                       for item in target_operands)
                or s.memory.reads_memory or s.memory.writes_memory or
                s.atomic.present or
                (s.barrier.present and not (
                    s.shell.has_memory_clobber and s.barrier.compiler_barrier and
                    not s.barrier.hardware_memory_barrier and
                    not s.barrier.instruction_serializing and
                    not s.barrier.speculation_control))):
            return reject(r, SemanticProofReasonCode.CONTROL_FLOW_UNPRESERVED)
    return finalize(r,(PreservationConclusion.ARCHITECTURE_EQUIVALENT,PreservationConclusion.SHELL_PRESERVED))
