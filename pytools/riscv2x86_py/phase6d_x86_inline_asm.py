from .phase6d_common import PreservationConclusion, SemanticProofReasonCode, finalize, reject
def prove(r):
    c,s,cc=r.constraints,r.source_model,r.compiler_capabilities
    if c.x86_memory_inline_asm_contract is not None:
        from .phase6d_x86_memory_asm import prove
        return prove(r)
    if not cc.supports_gnu_inline_asm:return reject(r,SemanticProofReasonCode.TARGET_CAPABILITY_MISSING)
    if c.x86_gnu_inline_asm_contract is None and c.x86_memory_inline_asm_contract is None:return reject(r,SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
    semantic_id = r.candidate_plan.metadata.get("renderer_semantic_contract_id")
    from .wide_integer_target import CONTRACT_BY_OPERATION, prove as prove_wide
    if semantic_id in CONTRACT_BY_OPERATION.values():return prove_wide(r)
    local_branch_select_route = semantic_id == "x86.gnu-att.local-branch-select.compare.u32-u64.v1"
    local_unconditional_jump_route = semantic_id == "x86.gnu-att.local-unconditional-jump.direct-copy.u32-u64.v2"
    local_cfg_route = local_branch_select_route or local_unconditional_jump_route
    if s.atomic.present or s.barrier.present or (s.operation.has_control_flow and not local_cfg_route):return reject(r,SemanticProofReasonCode.UNSUPPORTED_PLAN_KIND)
    if (s.shell.has_cc_clobber and not c.preserve_cc_clobber) or (s.shell.is_volatile and not c.preserve_volatile):return reject(r,SemanticProofReasonCode.SHELL_UNPRESERVED)
    if s.shell.has_memory_clobber and not c.memory_constraint.requires_memory_clobber:return reject(r,SemanticProofReasonCode.MEMORY_UNPRESERVED)
    contract = c.x86_gnu_inline_asm_contract
    if local_branch_select_route:
        select = s.local_branch_select
        operands = {item.source_operand_index: item for item in c.operand_constraints}
        source_operands = {item.source_operand_index: item for item in s.operands.operands}
        contract_select = None if contract is None else contract.local_branch_select
        if (select is None or contract_select is None or
                select.condition_kind.value not in {
                    "equal", "not_equal", "signed_less", "unsigned_less",
                    "signed_less_equal", "unsigned_less_equal",
                } or
                contract.value_operation_kind is not select.condition_kind or
                contract_select.condition_kind is not select.condition_kind or
                (contract_select.left_operand_index, contract_select.right_operand_index,
                 contract_select.true_value_operand_index, contract_select.false_value_operand_index,
                 contract_select.result_operand_index, contract_select.width_bits) !=
                (select.left_operand_index, select.right_operand_index,
                 select.true_value_operand_index, select.false_value_operand_index,
                 select.result_operand_index, select.width_bits) or
                not c.control_flow_constraint.preserve_control_flow or
                not c.control_flow_constraint.preserve_condition_codes or
                not c.preserve_cc_clobber):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        result = operands.get(select.result_operand_index)
        source_result = source_operands.get(select.result_operand_index)
        inputs = [operands.get(index) for index in (
            select.left_operand_index, select.right_operand_index,
            select.true_value_operand_index, select.false_value_operand_index,
        )]
        source_inputs = [source_operands.get(index) for index in (
            select.left_operand_index, select.right_operand_index,
            select.true_value_operand_index, select.false_value_operand_index,
        )]
        if (result is None or source_result is None or
                result.role.value != "output" or
                result.early_clobber is not source_result.early_clobber or
                result.required_width_bits != select.width_bits or
                result.required_width_bits not in {32, 64} or len(operands) != 5 or
                any(item is None or source_item is None or
                    item.role.value != "input" or item.early_clobber or
                    source_item.early_clobber or
                    item.early_clobber is not source_item.early_clobber or
                    item.required_width_bits != select.width_bits
                    for item, source_item in zip(inputs, source_inputs))):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        # The source model's true/false bindings are taken from canonical CFG
        # edges.  The registered recipe emits cmp + j{e,ne} and copies exactly
        # those two bindings, so the proof is route-specific rather than a
        # generic control-flow equivalence claim.
        return finalize(r, (PreservationConclusion.ARCHITECTURE_EQUIVALENT,
                            PreservationConclusion.SHELL_PRESERVED))
    if local_unconditional_jump_route:
        jump = s.local_unconditional_jump
        operands = {item.source_operand_index: item for item in c.operand_constraints}
        source_operands = {item.source_operand_index: item for item in s.operands.operands}
        contract_jump = None if contract is None else contract.local_unconditional_jump
        if (jump is None or contract_jump is None or
                contract.value_operation_kind.value != "copy" or
                (contract_jump.selected_input_operand_index,
                 contract_jump.result_operand_index, contract_jump.width_bits,
                 contract_jump.entry_block_address, contract_jump.target_block_address, contract_jump.jump_count) !=
                (jump.selected_input_operand_index, jump.result_operand_index,
                 jump.width_bits, jump.entry_block_address, jump.target_block_address, jump.jump_count) or
                type(jump.jump_count) is not int or jump.jump_count < 1 or
                not c.control_flow_constraint.preserve_control_flow or
                c.control_flow_constraint.preserve_condition_codes or
                c.preserve_cc_clobber is not s.shell.has_cc_clobber):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        result = operands.get(jump.result_operand_index)
        selected = operands.get(jump.selected_input_operand_index)
        source_result = source_operands.get(jump.result_operand_index)
        source_selected = source_operands.get(jump.selected_input_operand_index)
        if (result is None or selected is None or source_result is None or
                source_selected is None or result.role.value != "output" or
                selected.role.value != "input" or
                result.early_clobber is not source_result.early_clobber or
                selected.early_clobber is not source_selected.early_clobber or
                selected.early_clobber or result.required_width_bits != jump.width_bits or
                selected.required_width_bits != jump.width_bits or
                result.required_width_bits not in {32, 64}):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        # Every source input remains a GNU input in the derived contract.  The
        # selected value is copied; unused inputs preserve source C operand
        # evaluation rather than being silently removed with unreachable CFG.
        if any(source_item is None or item.role.value != "input" or
               item.early_clobber or source_item.early_clobber or
               item.early_clobber is not source_item.early_clobber or
               item.required_width_bits != jump.width_bits
               for index, item in operands.items()
               if index != jump.result_operand_index
               for source_item in (source_operands.get(index),)):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        return finalize(r, (PreservationConclusion.ARCHITECTURE_EQUIVALENT,
                            PreservationConclusion.SHELL_PRESERVED))
    if semantic_id == "x86.gnu-att.gpr.out-gpr-boolean-compare.u32-u64.v1":
        value = s.value_operation
        operands = {item.source_operand_index: item for item in c.operand_constraints}
        kinds = {
            "signed_less", "unsigned_less", "signed_less_equal",
            "unsigned_less_equal", "equal", "not_equal",
        }
        if (value is None or value.kind.value not in kinds or
                len(value.input_operand_indexes) != 2 or
                contract is None or contract.value_operation_kind is not value.kind or
                contract.immediate_value != value.immediate_value or
                not c.preserve_cc_clobber):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        output = operands.get(value.result_operand_index)
        left = operands.get(value.input_operand_indexes[0])
        right = operands.get(value.input_operand_indexes[1])
        source_output = next((item for item in s.operands.operands
                              if item.source_operand_index == value.result_operand_index), None)
        immediate = next((item.compiler_immediate_value for item in s.operands.operands
                          if item.source_operand_index == value.input_operand_indexes[1]), None)
        if (output is None or left is None or right is None or
                left.source_operand_index >= right.source_operand_index or
                immediate != value.immediate_value or
                source_output is None or output.early_clobber != source_output.early_clobber or
                output.role.value != "output" or
                left.role.value != "input" or right.role.value != "input" or
                output.required_width_bits not in {32, 64} or
                left.required_width_bits != output.required_width_bits or
                (right.required_width_bits != output.required_width_bits and
                 immediate is None)):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        # GNU ``r`` operands carry the exact XLEN bit patterns; the signed or
        # unsigned interpretation is supplied by the canonical comparison
        # operation and the registered x86 ``setcc`` contract, not guessed
        # from a host C type string.  This matters because Phase 4 currently
        # provides signless register bindings while p-code remains the
        # authoritative architecture-semantics source.
        return finalize(r, (PreservationConclusion.ARCHITECTURE_EQUIVALENT,
                            PreservationConclusion.SHELL_PRESERVED))
    if semantic_id == "x86.gnu-att.gpr.out-gpr-variable-shift.u32-u64.v1":
        value = s.value_operation
        operands = {item.source_operand_index: item for item in c.operand_constraints}
        if (value is None or value.immediate_value is not None or
                value.kind.value not in {"shift_left_register", "shift_right_logical_register", "shift_right_arithmetic_register"} or
                len(value.input_operand_indexes) != 2 or contract is None or
                contract.value_operation_kind is not value.kind or not c.preserve_cc_clobber):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        output = operands.get(value.result_operand_index)
        source = operands.get(value.input_operand_indexes[0])
        count = operands.get(value.input_operand_indexes[1])
        read_write = output is not None and output.role.value == "read_write"
        shape_matches = (source is output if read_write else
                         output is not None and output.role.value == "output" and output.early_clobber
                         and source is not None and source.role.value == "input")
        if (not shape_matches or count is None or count.role.value != "input" or
                count.gnu_constraint_body != "c" or
                output.required_width_bits not in {32, 64} or
                source.required_width_bits != output.required_width_bits or
                count.required_width_bits != output.required_width_bits):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        if (value.shift_count_mask is not None and
                value.shift_count_mask != output.required_width_bits - 1):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        return finalize(r, (PreservationConclusion.ARCHITECTURE_EQUIVALENT,
                            PreservationConclusion.SHELL_PRESERVED))
    if semantic_id == "x86.gnu-att.gpr.out-gpr-immediate-shift.u32-u64.v1":
        value = s.value_operation
        operands = {item.source_operand_index: item for item in c.operand_constraints}
        if (value is None or value.kind.value not in {
                "shift_left_immediate", "shift_right_logical_immediate",
                "shift_right_arithmetic_immediate"} or value.immediate_value is None or
                contract is None or contract.value_operation_kind is not value.kind or
                contract.immediate_value != value.immediate_value or
                r.candidate_plan.metadata.get("source_shift_amount") != value.immediate_value or
                not 0 <= value.immediate_value < s.xlen or not c.preserve_cc_clobber):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        output = operands.get(value.result_operand_index)
        source = operands.get(value.input_operand_indexes[0]) if len(value.input_operand_indexes) == 1 else None
        if (output is None or source is None or output.role.value != "output" or
                not output.early_clobber or source.role.value != "input" or
                output.required_width_bits not in {32, 64} or
                source.required_width_bits != output.required_width_bits or
                source.early_clobber):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        return finalize(r, (PreservationConclusion.ARCHITECTURE_EQUIVALENT,
                            PreservationConclusion.SHELL_PRESERVED))
    if semantic_id == "x86.gnu-att.gpr.straight-line-u32-u64.v1":
        program = s.value_program
        operands = {item.source_operand_index: item for item in c.operand_constraints}
        if (program is None or not program.complete or contract is None or
                contract.straight_line_program != program or
                r.candidate_plan.metadata.get("program_instruction_count") != len(program.instructions) or
                r.candidate_plan.metadata.get("program_width_bits") != program.width_bits or
                not c.preserve_cc_clobber or
                set(program.output_operand_indexes) != {item.source_operand_index for item in c.operand_constraints if item.role.value == "output"} or
                set(program.input_operand_indexes) != {item.source_operand_index for item in c.operand_constraints if item.role.value == "input"}):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        if (program.variable_shift_count_operand_index is not None and
                operands.get(program.variable_shift_count_operand_index) is None or
                (program.variable_shift_count_operand_index is not None and
                 operands[program.variable_shift_count_operand_index].gnu_constraint_body != "c")):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        for instruction in program.instructions:
            output = operands.get(instruction.output_operand_index)
            inputs = [operands.get(item) for item in instruction.input_operand_indexes]
            if (output is None or output.role.value != "output" or
                    output.required_width_bits != program.width_bits or
                    any(item is None or item.required_width_bits != program.width_bits for item in inputs)):
                return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        if program.value_schema_version == 2 and any(
                not operands[i].early_clobber for i in program.output_operand_indexes):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        return finalize(r, (PreservationConclusion.ARCHITECTURE_EQUIVALENT,
                            PreservationConclusion.SHELL_PRESERVED))
    if semantic_id == "x86.gnu-att.gpr.add-then-shl-imm.u32-u64.early-clobber.v1":
        value = s.value_operation
        operands = {item.source_operand_index: item for item in c.operand_constraints}
        if (value is None or value.kind.value != "add_then_shift_left_immediate" or
                value.temporary_operand_index is None or value.immediate_value is None or
                contract is None or contract.value_operation_kind is not value.kind or
                contract.immediate_value != value.immediate_value or
                r.candidate_plan.metadata.get("temporary_operand_index") != value.temporary_operand_index or
                r.candidate_plan.metadata.get("source_shift_amount") != value.immediate_value or
                len(operands) != 4):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        temporary = operands.get(value.temporary_operand_index)
        result = operands.get(value.result_operand_index)
        inputs = [operands.get(index) for index in value.input_operand_indexes]
        if (temporary is None or result is None or temporary.role.value != "output" or
                result.role.value != "output" or not temporary.early_clobber or
                result.early_clobber or temporary.required_width_bits not in {32, 64} or
                result.required_width_bits != temporary.required_width_bits or
                any(item is None or item.role.value != "input" or
                    item.required_width_bits != temporary.required_width_bits or
                    item.early_clobber for item in inputs) or
                not c.preserve_cc_clobber):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
        return finalize(r, (PreservationConclusion.ARCHITECTURE_EQUIVALENT,
                            PreservationConclusion.SHELL_PRESERVED))
    if semantic_id == "x86.gnu-att.gpr.out-gpr-immediate-binary.v1":
        source_value = s.value_operation
        if (
            source_value is None
            or source_value.immediate_value is None
            or contract is None
            or contract.immediate_value != source_value.immediate_value
            or r.candidate_plan.metadata.get("source_immediate_value") != source_value.immediate_value
            or not -(1 << 31) <= contract.immediate_value <= (1 << 31) - 1
        ):
            return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
    if (contract is not None and
            contract.value_operation_kind.value in {"unsigned_add", "unsigned_sub", "bit_and", "bit_or", "bit_xor"} and
            not c.preserve_cc_clobber):
        return reject(r, SemanticProofReasonCode.SHELL_UNPRESERVED)
    return finalize(r,(PreservationConclusion.ARCHITECTURE_EQUIVALENT,PreservationConclusion.SHELL_PRESERVED))
