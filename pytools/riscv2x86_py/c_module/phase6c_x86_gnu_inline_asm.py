"""Phase 6C-4 register-only x86 GNU inline-asm contracts."""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING
from ..source_model_diagnostics import constraint_details
from ..plan_types import TargetLoweringKind, TargetLoweringPlan
from ..source_model import SourceOperandAccess, SourceOperandKind, SourceSemanticModel, SourceValueOperationKind, SourceStraightLineValueProgram

if TYPE_CHECKING:
    from ..phase6c_constraints import TargetConstraintDerivationResult, TargetEnvironment

class X86OperandRole(str, Enum):
    INPUT="input"; OUTPUT="output"; READ_WRITE="read_write"

@dataclass(frozen=True)
class X86GprOperandContract:
    source_operand_index: int
    role: X86OperandRole
    width_bits: int
    signedness: str
    host_c_type_id: str | None
    upper_bits_policy: str
    fixed_register_name: str | None = None
    tied_to_source_operand_index: int | None = None
    early_clobber: bool = False
    immediate: bool = False

@dataclass(frozen=True)
class X86GnuInlineAsmContract:
    operands: tuple[X86GprOperandContract, ...]
    volatile: bool
    cc_clobber: bool
    required_target_feature: str
    value_operation_kind: SourceValueOperationKind
    immediate_value: int | None = None
    straight_line_program: SourceStraightLineValueProgram | None = None
    # A local branch-select is not an asm-goto contract: all successors stay
    # within the template and merge into a declared result operand.  Keep its
    # binding facts in the derived constraint so 6D and 6F never need to
    # recover them from p-code, labels, or a template.
    local_branch_select: "X86LocalBranchSelectContract | None" = None
    local_unconditional_jump: "X86LocalUnconditionalJumpContract | None" = None
    implicit_clobbers: tuple[str, ...] = ()
    operand_relation_identity: str = ""
    allowed_operand_permutations: tuple[tuple[int, ...], ...] = ()

@dataclass(frozen=True)
class X86LocalBranchSelectContract:
    condition_kind: SourceValueOperationKind
    left_operand_index: int
    right_operand_index: int
    true_value_operand_index: int
    false_value_operand_index: int
    result_operand_index: int
    width_bits: int

@dataclass(frozen=True)
class X86LocalUnconditionalJumpContract:
    selected_input_operand_index: int
    result_operand_index: int
    width_bits: int
    entry_block_address: int
    target_block_address: int
    jump_count: int = 1

def _fail(plan, code, details=None):
    from ..phase6c_constraints import TargetConstraintDerivationResult, TargetConstraintReasonCode
    return TargetConstraintDerivationResult.failure(plan_id=plan.plan_id, reason_codes=(getattr(TargetConstraintReasonCode, code),), details={} if details is None else details)


_SUPPORTED_RENDERER_CONTRACTS = frozenset({
    "x86.gnu-att.gpr.out-gpr-immediate-binary.v1",
    "x86.gnu-att.gpr.out-gpr-gpr-binary.v1",
    "x86.gnu-att.gpr.rw-gpr-binary.v1",
    "x86.gnu-att.gpr.rw-immediate-binary.v1",
    "x86.gnu-att.gpr.rw-early-clobber-binary.v1",
    "x86.gnu-att.gpr.add-then-shl-imm.u32-u64.early-clobber.v1",
    "x86.gnu-att.gpr.straight-line-u32-u64.v1",
    "x86.gnu-att.gpr.out-gpr-variable-shift.u32-u64.v1",
    "x86.gnu-att.gpr.out-gpr-immediate-shift.u32-u64.v1",
    "x86.gnu-att.gpr.out-gpr-boolean-compare.u32-u64.v1",
    "x86.gnu-att.local-branch-select.compare.u32-u64.v1",
    "x86.gnu-att.local-unconditional-jump.direct-copy.u32-u64.v2",
})


def _validate_renderer_operand_contract(candidate_plan, operands, target_operands):
    """Validate the concrete contract selected by Phase 6B.

    This is a derivation-time compatibility check, not renderer inference:
    unknown variants and operand shapes without a registered proof-compatible
    recipe are rejected before they can reach Phase 6D/6E.
    """
    from ..phase6c_constraints import TargetOperandClass

    semantic_id = candidate_plan.metadata.get("renderer_semantic_contract_id")
    if semantic_id not in _SUPPORTED_RENDERER_CONTRACTS:
        return _fail(candidate_plan, "X86_INLINE_ASM_SEMANTIC_CONTRACT_UNSUPPORTED", {
            "renderer_semantic_contract_id": str(semantic_id),
        })

    # Phase 6C owns the concrete GNU operand contract.  Keep the structured
    # renderer contract and the generic target operand constraint in exact
    # agreement, including early-clobber.  Some routes deliberately strengthen
    # an output to early-clobber while local CFG routes carry the authoritative
    # source shell value unchanged; neither case may be silently discarded by
    # the route-specific applicability checks below.
    contract_operands = {op.source_operand_index: op for op in operands}
    target_by_index = {op.source_operand_index: op for op in target_operands}
    if (set(contract_operands) != set(target_by_index) or any(
            contract_operands[index].early_clobber is not
            target_by_index[index].early_clobber
            for index in contract_operands)):
        return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
            "renderer_semantic_contract_id": str(semantic_id),
            "expected": "exact_early_clobber_binding",
        })

    if semantic_id == "x86.gnu-att.gpr.straight-line-u32-u64.v1":
        program = getattr(candidate_plan, "metadata", {}).get("program_instruction_count")
        outputs = [op for op in target_operands if op.role.name == "OUTPUT"]
        inputs = [op for op in target_operands if op.role.name == "INPUT"]
        if (not isinstance(program, int) or program < 2 or not outputs or not inputs or
                any(item.required_width_bits not in {32, 64} or
                    TargetOperandClass.GENERAL_REGISTER not in item.allowed_classes or
                    item.requires_fixed_register or item.tied_to_source_operand_index is not None
                    for item in (*outputs, *inputs))):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "complete_straight_line_gpr_program_operands",
            })
        widths = {item.required_width_bits for item in (*outputs, *inputs)}
        if len(widths) != 1:
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "uniform_32_or_64_bit_gpr_operands",
            })
        return None

    if semantic_id == "x86.gnu-att.gpr.out-gpr-variable-shift.u32-u64.v1":
        outputs = [op for op in target_operands if op.role.name in {"OUTPUT", "READ_WRITE"}]
        inputs = [op for op in target_operands if op.role.name == "INPUT"]
        read_write = len(outputs) == 1 and outputs[0].role.name == "READ_WRITE"
        expected_inputs = 1 if read_write else 2
        if (len(outputs) != 1 or len(inputs) != expected_inputs
                or (not read_write and not outputs[0].early_clobber) or
                outputs[0].required_width_bits not in {32, 64} or
                any(item.required_width_bits != outputs[0].required_width_bits or
                    item.early_clobber or item.requires_fixed_register or
                    TargetOperandClass.GENERAL_REGISTER not in item.allowed_classes
                    for item in inputs)):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "early_clobber_output_value_and_cl_shift_inputs",
            })
        return None

    if semantic_id == "x86.gnu-att.gpr.out-gpr-immediate-shift.u32-u64.v1":
        outputs = [op for op in target_operands if op.role.name == "OUTPUT"]
        inputs = [op for op in target_operands if op.role.name == "INPUT"
                  and TargetOperandClass.IMMEDIATE not in op.allowed_classes]
        if (len(outputs) != 1 or len(inputs) != 1 or not outputs[0].early_clobber or
                outputs[0].required_width_bits not in {32, 64} or
                any(item.required_width_bits != outputs[0].required_width_bits or
                    item.early_clobber or item.requires_fixed_register or
                    item.tied_to_source_operand_index is not None or
                    TargetOperandClass.GENERAL_REGISTER not in item.allowed_classes
                    for item in inputs)):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "early_clobber_output_and_one_gpr_input_for_immediate_shift",
            })
        return None

    if semantic_id == "x86.gnu-att.gpr.out-gpr-boolean-compare.u32-u64.v1":
        outputs = [op for op in target_operands if op.role.name == "OUTPUT"]
        inputs = [op for op in target_operands if op.role.name == "INPUT"]
        if (len(outputs) != 1 or len(inputs) != 2 or
                outputs[0].required_width_bits not in {32, 64} or
                any((item in inputs and item.early_clobber) or item.requires_fixed_register or
                    (TargetOperandClass.IMMEDIATE not in item.allowed_classes and
                     (item.required_width_bits != outputs[0].required_width_bits or
                      TargetOperandClass.GENERAL_REGISTER not in item.allowed_classes))
                    for item in (*outputs, *inputs))):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "output_and_two_gpr_inputs_for_boolean_compare",
            })
        return None

    if semantic_id == "x86.gnu-att.local-branch-select.compare.u32-u64.v1":
        outputs = [op for op in target_operands if op.role.name == "OUTPUT"]
        inputs = [op for op in target_operands if op.role.name == "INPUT"]
        if (len(outputs) != 1 or len(inputs) != 4 or
                outputs[0].required_width_bits not in {32, 64} or
                outputs[0].requires_fixed_register or
                outputs[0].tied_to_source_operand_index is not None or
                TargetOperandClass.GENERAL_REGISTER not in outputs[0].allowed_classes or
                any(item.required_width_bits != outputs[0].required_width_bits or
                    item.early_clobber or item.requires_fixed_register or
                    item.tied_to_source_operand_index is not None or
                    TargetOperandClass.GENERAL_REGISTER not in item.allowed_classes
                    for item in inputs)):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "output_and_four_uniform_gpr_inputs_for_local_branch_select",
            })
        return None

    if semantic_id == "x86.gnu-att.local-unconditional-jump.direct-copy.u32-u64.v2":
        outputs = [op for op in target_operands if op.role.name == "OUTPUT"]
        inputs = [op for op in target_operands if op.role.name == "INPUT"]
        if (len(outputs) != 1 or not inputs or
                outputs[0].required_width_bits not in {32, 64} or
                outputs[0].requires_fixed_register or
                outputs[0].tied_to_source_operand_index is not None or
                TargetOperandClass.GENERAL_REGISTER not in outputs[0].allowed_classes or
                any(item.required_width_bits != outputs[0].required_width_bits or
                    item.early_clobber or item.requires_fixed_register or
                    item.tied_to_source_operand_index is not None or
                    TargetOperandClass.GENERAL_REGISTER not in item.allowed_classes
                    for item in inputs)):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "one_output_and_uniform_gpr_inputs_for_local_unconditional_jump",
            })
        return None

    if semantic_id == "x86.gnu-att.gpr.add-then-shl-imm.u32-u64.early-clobber.v1":
        outputs = [op for op in target_operands if op.role.name == "OUTPUT"]
        inputs = [op for op in target_operands if op.role.name == "INPUT"]
        if len(outputs) != 2 or len(inputs) != 2:
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "two_outputs_and_two_inputs",
            })
        temporary, result = outputs
        if (
            temporary.required_width_bits not in {32, 64}
            or not temporary.early_clobber or result.early_clobber
            or any(item.required_width_bits != temporary.required_width_bits
                   or (item is not temporary and item.early_clobber)
                   or item.tied_to_source_operand_index is not None
                   or item.requires_fixed_register
                   or TargetOperandClass.GENERAL_REGISTER not in item.allowed_classes
                   for item in (*outputs, *inputs))
            or temporary.tied_to_source_operand_index is not None
            or result.tied_to_source_operand_index is not None
        ):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "matching_gpr_outputs_with_early_clobber_temporary",
            })
        return None

    if semantic_id in {
        "x86.gnu-att.gpr.out-gpr-gpr-binary.v1",
        "x86.gnu-att.gpr.out-gpr-immediate-binary.v1",
    }:
        outputs = [op for op in target_operands if op.role.name == "OUTPUT"]
        inputs = [op for op in target_operands if op.role.name == "INPUT"]
        if semantic_id.endswith("immediate-binary.v1"):
            inputs = [item for item in inputs if TargetOperandClass.IMMEDIATE not in item.allowed_classes]
        expected_input_count = 1 if semantic_id.endswith("immediate-binary.v1") else 2
        if len(outputs) != 1 or len(inputs) != expected_input_count:
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": f"one_early_clobber_output_and_{expected_input_count}_register_inputs",
            })
        output = outputs[0]
        if (
            output.required_width_bits not in {32, 64}
            or not output.early_clobber
            or output.tied_to_source_operand_index is not None
            or output.requires_fixed_register
            or TargetOperandClass.GENERAL_REGISTER not in output.allowed_classes
            or any(
                item.required_width_bits != output.required_width_bits
                or item.early_clobber
                or item.tied_to_source_operand_index is not None
                or item.requires_fixed_register
                or TargetOperandClass.GENERAL_REGISTER not in item.allowed_classes
                for item in inputs
            )
        ):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": semantic_id,
                "expected": "matching_32_or_64_bit_gpr_operands",
            })
        return None

    outputs = [op for op in target_operands if op.role.name == "READ_WRITE"]
    inputs = [op for op in target_operands if op.role.name == "INPUT"]
    if semantic_id == "x86.gnu-att.gpr.rw-immediate-binary.v1" and not inputs:
        if (len(outputs) == 1 and outputs[0].required_width_bits in {32, 64}
                and outputs[0].allowed_classes == frozenset({TargetOperandClass.GENERAL_REGISTER})
                and outputs[0].tied_to_source_operand_index is None
                and not outputs[0].requires_fixed_register):
            return None
    if len(outputs) != 1 or len(inputs) != 1:
        return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
            "renderer_semantic_contract_id": semantic_id,
            "expected": "one_read_write_output_and_one_input",
        })

    output, input_ = outputs[0], inputs[0]
    if output.required_width_bits not in {32, 64} or input_.required_width_bits != output.required_width_bits:
        return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
            "renderer_semantic_contract_id": semantic_id,
            "expected": "matching_32_or_64_bit_operands",
        })
    if output.tied_to_source_operand_index is not None or input_.tied_to_source_operand_index is not None:
        return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
            "renderer_semantic_contract_id": semantic_id,
            "expected": "no_tied_operand",
        })
    if output.requires_fixed_register or input_.requires_fixed_register:
        return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
            "renderer_semantic_contract_id": semantic_id,
            "expected": "no_fixed_register",
        })
    if TargetOperandClass.GENERAL_REGISTER not in output.allowed_classes:
        return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
            "renderer_semantic_contract_id": semantic_id,
            "expected": "gpr_read_write_output",
        })

    if semantic_id == "x86.gnu-att.gpr.rw-gpr-binary.v1":
        ok = (TargetOperandClass.GENERAL_REGISTER in input_.allowed_classes and
              not output.early_clobber and not input_.early_clobber)
    elif semantic_id == "x86.gnu-att.gpr.rw-immediate-binary.v1":
        ok = (TargetOperandClass.IMMEDIATE in input_.allowed_classes and
              not output.early_clobber and not input_.early_clobber)
    else:
        ok = (TargetOperandClass.GENERAL_REGISTER in input_.allowed_classes and
              output.early_clobber and not input_.early_clobber)
    if not ok:
        return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
            "renderer_semantic_contract_id": semantic_id,
            "expected": "registered_operand_variant",
        })
    return None

def derive_x86_gnu_inline_asm_constraints(source_model: SourceSemanticModel, candidate_plan: TargetLoweringPlan, target_environment: "TargetEnvironment") -> "TargetConstraintDerivationResult":
    from ..phase6c_constraints import TargetConstraintDerivationResult, TargetConstraintModel, TargetMemoryConstraint, TargetControlFlowConstraint, TargetOperandConstraint, TargetOperandRole, TargetOperandClass
    if candidate_plan.kind is not TargetLoweringKind.X86_GNU_INLINE_ASM: return _fail(candidate_plan,"X86_INLINE_ASM_PLAN_KIND_MISMATCH")
    feature="x86:gpr_inline_asm"
    if feature not in target_environment.available_features: return _fail(candidate_plan,"X86_INLINE_ASM_FEATURE_UNAVAILABLE",{"feature":feature})
    semantic_id = candidate_plan.metadata.get("renderer_semantic_contract_id")
    from ..wide_integer_target import CONTRACT_BY_OPERATION, derive as derive_wide
    if semantic_id in CONTRACT_BY_OPERATION.values():
        return derive_wide(source_model,candidate_plan,target_environment)
    local_branch_select_route = semantic_id == "x86.gnu-att.local-branch-select.compare.u32-u64.v1"
    local_unconditional_jump_route = semantic_id == "x86.gnu-att.local-unconditional-jump.direct-copy.u32-u64.v2"
    local_cfg_route = local_branch_select_route or local_unconditional_jump_route
    if not source_model.operands.complete or not source_model.operation.complete or not source_model.implicit_state.complete: return _fail(candidate_plan,"X86_INLINE_ASM_SOURCE_INCOMPLETE", constraint_details(source_model))
    if ((not local_cfg_route and source_model.operation.kind.value != "register_only") or
            source_model.operation.reads_memory or source_model.operation.writes_memory or
            source_model.memory.reads_memory or source_model.memory.writes_memory or
            source_model.atomic.present or source_model.barrier.present): return _fail(candidate_plan,"X86_INLINE_ASM_NON_REGISTER_SEMANTICS")
    cf=source_model.control_flow
    if (not local_cfg_route and (source_model.operation.has_control_flow or source_model.operation.has_call or source_model.operation.has_return is not False or source_model.operation.may_trap is not False or cf.has_internal_branch or cf.has_call or cf.has_return is not False or cf.has_asm_goto or cf.has_multiple_exits or cf.has_indirect_control_flow is not False)): return _fail(candidate_plan,"X86_INLINE_ASM_CONTROL_FLOW_UNSUPPORTED")
    if local_branch_select_route:
        select = source_model.local_branch_select
        if (select is None or select.condition_kind not in {
                SourceValueOperationKind.EQUAL, SourceValueOperationKind.NOT_EQUAL,
                SourceValueOperationKind.SIGNED_LESS, SourceValueOperationKind.UNSIGNED_LESS,
                SourceValueOperationKind.SIGNED_LESS_EQUAL, SourceValueOperationKind.UNSIGNED_LESS_EQUAL,
            } or
                not source_model.operation.has_control_flow or source_model.operation.may_trap is not False or
                not cf.has_internal_branch or cf.has_call or cf.has_return is not False or cf.has_asm_goto or
                cf.has_multiple_exits or cf.has_indirect_control_flow is not False or cf.has_unknown_target):
            return _fail(candidate_plan, "X86_INLINE_ASM_CONTROL_FLOW_UNSUPPORTED")
    if local_unconditional_jump_route:
        jump = source_model.local_unconditional_jump
        if (jump is None or not source_model.operation.has_control_flow or
                source_model.operation.may_trap is not False or
                not cf.has_internal_branch or cf.has_call or
                cf.has_return is not False or cf.has_asm_goto or
                cf.has_multiple_exits or cf.has_indirect_control_flow is not False or
                cf.has_unknown_target):
            return _fail(candidate_plan, "X86_INLINE_ASM_CONTROL_FLOW_UNSUPPORTED")
    st=source_model.implicit_state
    if source_model.registers.reads_or_writes_stack_pointer or source_model.registers.reads_or_writes_frame_pointer or st.reads_stack_pointer or st.writes_stack_pointer or st.reads_frame_pointer or st.writes_frame_pointer or st.reads_implicit_machine_state or st.writes_implicit_machine_state: return _fail(candidate_plan,"X86_INLINE_ASM_IMPLICIT_STATE_UNSUPPORTED")
    shell=source_model.shell
    if shell.has_memory_clobber or shell.has_asm_goto or shell.has_external_control_flow: return _fail(candidate_plan,"X86_INLINE_ASM_SHELL_UNSUPPORTED")
    if (not local_cfg_route and (source_model.value_operation is None or not source_model.value_operation.complete) and
            (source_model.value_program is None or not source_model.value_program.complete)):
        return _fail(candidate_plan,"X86_INLINE_ASM_SOURCE_INCOMPLETE", constraint_details(source_model))
    if source_model.value_operation is not None and source_model.value_operation.kind.value in CONTRACT_BY_OPERATION:
        return _fail(candidate_plan,"X86_INLINE_ASM_SEMANTIC_CONTRACT_UNSUPPORTED")
    program_route = semantic_id == "x86.gnu-att.gpr.straight-line-u32-u64.v1"
    variable_shift_route = semantic_id == "x86.gnu-att.gpr.out-gpr-variable-shift.u32-u64.v1"
    comparison_route = semantic_id == "x86.gnu-att.gpr.out-gpr-boolean-compare.u32-u64.v1"
    branch_select_contract = None
    local_jump_contract = None
    if local_branch_select_route:
        select = source_model.local_branch_select
        assert select is not None
        branch_select_contract = X86LocalBranchSelectContract(
            select.condition_kind, select.left_operand_index, select.right_operand_index,
            select.true_value_operand_index, select.false_value_operand_index,
            select.result_operand_index, select.width_bits,
        )
    if local_unconditional_jump_route:
        jump = source_model.local_unconditional_jump
        assert jump is not None
        local_jump_contract = X86LocalUnconditionalJumpContract(
            jump.selected_input_operand_index, jump.result_operand_index,
            jump.width_bits, jump.entry_block_address, jump.target_block_address, jump.jump_count,
        )
    if program_route:
        program = source_model.value_program
        if (program is None or not program.complete or
                candidate_plan.metadata.get("program_instruction_count") != len(program.instructions) or
                candidate_plan.metadata.get("program_width_bits") != program.width_bits):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": str(semantic_id),
                "expected": "matching_authoritative_straight_line_program",
            })
    if variable_shift_route:
        value = source_model.value_operation
        if (value is None or value.immediate_value is not None or
                value.kind not in {SourceValueOperationKind.SHIFT_LEFT_REGISTER,
                                   SourceValueOperationKind.SHIFT_RIGHT_LOGICAL_REGISTER,
                                   SourceValueOperationKind.SHIFT_RIGHT_ARITHMETIC_REGISTER} or
                len(value.input_operand_indexes) != 2):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": str(semantic_id),
                "expected": "proven_register_count_shift",
            })
    if comparison_route:
        value = source_model.value_operation
        if (value is None or value.kind not in {
                SourceValueOperationKind.SIGNED_LESS,
                SourceValueOperationKind.UNSIGNED_LESS,
                SourceValueOperationKind.SIGNED_LESS_EQUAL,
                SourceValueOperationKind.UNSIGNED_LESS_EQUAL,
                SourceValueOperationKind.EQUAL,
                SourceValueOperationKind.NOT_EQUAL,
            } or len(value.input_operand_indexes) != 2):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": str(semantic_id),
                "expected": "proven_boolean_comparison",
            })
    sequence_route = semantic_id == "x86.gnu-att.gpr.add-then-shl-imm.u32-u64.early-clobber.v1"
    immediate_route = semantic_id == "x86.gnu-att.gpr.out-gpr-immediate-binary.v1"
    immediate_shift_route = semantic_id == "x86.gnu-att.gpr.out-gpr-immediate-shift.u32-u64.v1"
    if sequence_route:
        value = source_model.value_operation
        if (
            value.kind is not SourceValueOperationKind.ADD_THEN_SHIFT_LEFT_IMMEDIATE
            or value.temporary_operand_index is None
            or value.immediate_value is None
            or candidate_plan.metadata.get("temporary_operand_index") != value.temporary_operand_index
            or candidate_plan.metadata.get("source_shift_amount") != value.immediate_value
        ):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": str(semantic_id),
                "expected": "proven_add_then_shift_left_sequence",
            })
    if immediate_route:
        immediate_value = source_model.value_operation.immediate_value
        if (
            immediate_value is None
            or candidate_plan.metadata.get("source_immediate_value") != immediate_value
        ):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": str(semantic_id),
                "expected": "proven_matching_immediate_value",
            })
    if immediate_shift_route:
        value = source_model.value_operation
        if (value is None or value.kind not in {
                SourceValueOperationKind.SHIFT_LEFT_IMMEDIATE,
                SourceValueOperationKind.SHIFT_RIGHT_LOGICAL_IMMEDIATE,
                SourceValueOperationKind.SHIFT_RIGHT_ARITHMETIC_IMMEDIATE,
            } or value.immediate_value is None or
                not 0 <= value.immediate_value < source_model.xlen or
                candidate_plan.metadata.get("source_shift_amount") != value.immediate_value):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
                "renderer_semantic_contract_id": str(semantic_id),
                "expected": "proven_immediate_shift_count",
            })
    if ".gpr.rw-" in semantic_id:
        value = source_model.value_operation
        register_inputs = tuple(item.source_operand_index for item in source_model.operands.operands
                                if item.access is SourceOperandAccess.INPUT
                                and item.kind is not SourceOperandKind.IMMEDIATE)
        if (value is None or value.input_operand_indexes != (value.result_operand_index, *register_inputs)
                or value.kind not in {SourceValueOperationKind.UNSIGNED_ADD, SourceValueOperationKind.UNSIGNED_SUB,
                                      SourceValueOperationKind.BIT_AND, SourceValueOperationKind.BIT_OR,
                                      SourceValueOperationKind.BIT_XOR}):
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH")
        if semantic_id.endswith("rw-immediate-binary.v1") and value.immediate_value is None:
            return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH")
    if (source_model.value_operation is not None and
          source_model.value_operation.immediate_value is not None and
          not sequence_route and not immediate_route and not immediate_shift_route and not program_route and not comparison_route
          and not semantic_id.endswith("rw-immediate-binary.v1")):
        return _fail(candidate_plan, "X86_INLINE_ASM_OPERAND_CONTRACT_MISMATCH", {
            "renderer_semantic_contract_id": str(semantic_id),
            "expected": "dedicated_immediate_contract",
        })
    operands=[]; target_operands=[]
    for op in source_model.operands.operands:
        if op.kind not in {SourceOperandKind.REGISTER,SourceOperandKind.IMMEDIATE,SourceOperandKind.FIXED_REGISTER} or op.width_bits not in {8,16,32,64} or op.signedness.value == "unknown": return _fail(candidate_plan,"X86_INLINE_ASM_OPERAND_UNSUPPORTED",{"source_operand_index":op.source_operand_index})
        if op.access is SourceOperandAccess.INPUT: role=X86OperandRole.INPUT
        elif op.access is SourceOperandAccess.OUTPUT: role=X86OperandRole.OUTPUT
        elif op.access is SourceOperandAccess.READ_WRITE: role=X86OperandRole.READ_WRITE
        else: return _fail(candidate_plan,"X86_INLINE_ASM_OPERAND_UNSUPPORTED",{"source_operand_index":op.source_operand_index})
        if role is not X86OperandRole.OUTPUT and op.expression is None: return _fail(candidate_plan,"X86_INLINE_ASM_BINDING_INCOMPLETE",{"source_operand_index":op.source_operand_index})
        if role is not X86OperandRole.INPUT and (op.lvalue is None or not op.lvalue.is_modifiable): return _fail(candidate_plan,"X86_INLINE_ASM_BINDING_INCOMPLETE",{"source_operand_index":op.source_operand_index})
        host=(op.lvalue.c_type_id if role is not X86OperandRole.INPUT else op.expression.c_type_id)
        target_early_clobber = op.early_clobber or (
            program_route and source_model.value_program.value_schema_version == 2
            and role is X86OperandRole.OUTPUT
        ) or (
            candidate_plan.metadata.get("renderer_semantic_contract_id") in {
                "x86.gnu-att.gpr.out-gpr-gpr-binary.v1",
                "x86.gnu-att.gpr.out-gpr-immediate-binary.v1",
                "x86.gnu-att.gpr.out-gpr-variable-shift.u32-u64.v1",
                "x86.gnu-att.gpr.out-gpr-immediate-shift.u32-u64.v1",
            }
            and role is X86OperandRole.OUTPUT
        )
        operands.append(X86GprOperandContract(op.source_operand_index,role,op.width_bits,op.signedness.value,host,"zero_extend" if op.width_bits==32 else "preserve",op.fixed_register_name,op.tied_to_source_operand_index,target_early_clobber,op.kind is SourceOperandKind.IMMEDIATE))
        allowed = frozenset({TargetOperandClass.IMMEDIATE}) if op.kind is SourceOperandKind.IMMEDIATE else frozenset({TargetOperandClass.GENERAL_REGISTER})
        count_index = (
            source_model.value_program.variable_shift_count_operand_index
            if program_route and source_model.value_program is not None
            else (source_model.value_operation.input_operand_indexes[1]
                  if variable_shift_route else None)
        )
        target_operands.append(TargetOperandConstraint(op.source_operand_index, {X86OperandRole.INPUT:TargetOperandRole.INPUT,X86OperandRole.OUTPUT:TargetOperandRole.OUTPUT,X86OperandRole.READ_WRITE:TargetOperandRole.READ_WRITE}[role], allowed, op.tied_to_source_operand_index, target_early_clobber, op.width_bits, op.signedness, op.kind is SourceOperandKind.FIXED_REGISTER, op.fixed_register_name, "c" if op.source_operand_index == count_index else None))
    contract_failure = _validate_renderer_operand_contract(
        candidate_plan, operands, target_operands,
    )
    if contract_failure is not None:
        return contract_failure
    target_writes_cc = local_branch_select_route or program_route or variable_shift_route or immediate_shift_route or comparison_route or (source_model.value_operation is not None and source_model.value_operation.kind in {SourceValueOperationKind.UNSIGNED_ADD, SourceValueOperationKind.UNSIGNED_SUB, SourceValueOperationKind.BIT_AND, SourceValueOperationKind.BIT_OR, SourceValueOperationKind.BIT_XOR, SourceValueOperationKind.ADD_THEN_SHIFT_LEFT_IMMEDIATE})
    operation_kind = (branch_select_contract.condition_kind if branch_select_contract is not None else
                      (SourceValueOperationKind.COPY if local_jump_contract is not None else
                       (SourceValueOperationKind.COPY if program_route else source_model.value_operation.kind)))
    immediate_value = None if (program_route or local_cfg_route) else source_model.value_operation.immediate_value
    return TargetConstraintDerivationResult.succeeded(TargetConstraintModel(plan_id=candidate_plan.plan_id,environment=target_environment,operand_constraints=tuple(target_operands),x86_gnu_inline_asm_contract=X86GnuInlineAsmContract(tuple(operands),shell.is_volatile,shell.has_cc_clobber or target_writes_cc,feature,operation_kind,immediate_value,source_model.value_program if program_route else None,branch_select_contract,local_jump_contract),memory_constraint=TargetMemoryConstraint(),control_flow_constraint=TargetControlFlowConstraint(preserve_control_flow=local_cfg_route, preserve_condition_codes=local_branch_select_route),preserve_volatile=shell.is_volatile,preserve_cc_clobber=shell.has_cc_clobber or target_writes_cc))
