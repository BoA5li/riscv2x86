"""Phase 6C-7 structured CFG and asm-goto contracts; derived fail-closed."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..plan_types import TargetLoweringKind, TargetLoweringPlan
from ..source_model import AsmGotoControlFlowAuthority, SourceSemanticModel

if TYPE_CHECKING:
    from ..phase6c_constraints import TargetConstraintDerivationResult, TargetEnvironment


@dataclass(frozen=True)
class TargetSuccessorContinuation:
    source_block_address: int
    source_successor_address: int
    edge_kind: str
    target_continuation_id: str


@dataclass(frozen=True)
class AsmGotoLabelContract:
    label: str
    source_continuation_id: str
    target_continuation_id: str


@dataclass(frozen=True)
class StructuredControlFlowContract:
    """Renderer-independent target CFG contract, never raw asm-goto text."""
    continuations: tuple[TargetSuccessorContinuation, ...]
    fallthrough_continuations: tuple[str, ...]
    asm_goto_labels: tuple[AsmGotoLabelContract, ...]
    uses_asm_goto: bool
    has_multiple_exits: bool
    preserves_return: bool
    preserves_noreturn: bool
    # These fields are source-model/plan facts, not renderer deductions.  A
    # contract that needs an actual branch expression must provide a stable
    # binding id before a recipe registry may render it.
    semantic_contract_id: str = ""
    branch_condition_binding_id: str | None = None
    state_merge_requirements: tuple[str, ...] = ()
    has_exception_or_trap_edge: bool = False
    asm_goto_fallthrough_continuation_id: str | None = None
    asm_goto_successor_continuation_ids: tuple[str, ...] = ()
    asm_goto_authority: AsmGotoControlFlowAuthority | None = None


def _failure(plan, name, details=None):
    from ..phase6c_constraints import TargetConstraintDerivationResult, TargetConstraintReasonCode
    return TargetConstraintDerivationResult.failure(plan_id=plan.plan_id,
        reason_codes=(getattr(TargetConstraintReasonCode, name),), details={} if details is None else details)


def derive_structured_control_flow_constraints(source_model: SourceSemanticModel, candidate_plan: TargetLoweringPlan, target_environment: "TargetEnvironment") -> "TargetConstraintDerivationResult":
    """Use only SourceSemanticModel's normalized control-flow contract."""
    from ..phase6c_constraints import (
        TargetConstraintDerivationResult, TargetConstraintModel,
        TargetMemoryConstraint, TargetControlFlowConstraint,
        TargetOperandConstraint, TargetOperandRole, TargetOperandClass,
    )
    from ..source_model import SourceOperandAccess, SourceOperandKind
    if candidate_plan.kind is not TargetLoweringKind.STRUCTURED_CONTROL_FLOW:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_PLAN_KIND_MISMATCH")
    cf = source_model.control_flow
    if not source_model.operation.complete or not cf.cfg_ok:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_SOURCE_INCOMPLETE")
    # A renderer may not turn a possibly trapping operation into an ordinary
    # branch.  Exception/trap edges need their own registered route.
    if source_model.operation.may_trap is not False:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_SOURCE_INCOMPLETE")
    if cf.has_unknown_target:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_UNKNOWN_TARGET")
    if cf.has_indirect_control_flow is not False:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_INDIRECT_UNSUPPORTED")
    if cf.has_call or cf.has_tail_call is True or cf.has_return is True:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_CALL_OR_RETURN_UNSUPPORTED")
    if not cf.successors_complete:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_SUCCESSORS_INCOMPLETE")
    if cf.has_asm_goto and not target_environment.supports_gnu_asm_goto:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_ASM_GOTO_UNAVAILABLE")
    if cf.has_asm_goto and not cf.asm_goto_label_bindings_complete:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_LABEL_BINDINGS_INCOMPLETE")
    # The currently registered family has exactly one taken C label and one
    # fallthrough continuation.  Multiple exits/non-local dependencies need
    # their own source-CFG + proof + renderer contract.
    if cf.has_asm_goto and (cf.has_multiple_exits or cf.has_non_local_control_dependency):
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_BRANCH_CONDITION_UNSUPPORTED")
    # This is intentionally a narrow contract family.  A condition is never
    # reconstructed from template text here: Phase 4 recorded a normalized
    # fact and Phase 6A exposed it through SourceSemanticModel.
    from ..asm_goto_region import PREDICATE_CONTRACTS, predicate_operand_indexes
    branch_operands = ()
    if cf.has_asm_goto:
        authority = cf.asm_goto_authority
        if (authority is None or not authority.complete or
                authority.fragment_id == "" or
                authority.condition_kind != cf.asm_goto_condition_kind or
                authority.condition_kind not in PREDICATE_CONTRACTS or
                cf.asm_goto_condition_operand_index is None):
            return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_BRANCH_CONDITION_UNSUPPORTED")
        expected_binding = (
            f"asm-goto:{cf.asm_goto_condition_kind}:operand:"
            f"{cf.asm_goto_condition_operand_index}"
        )
        if candidate_plan.metadata.get("cfg_branch_condition_binding_id") != expected_binding:
            return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_BRANCH_CONDITION_UNSUPPORTED")
        indexes = predicate_operand_indexes(authority)
        by_index = {item.source_operand_index: item for item in source_model.operands.operands}
        if not indexes or indexes[0] != cf.asm_goto_condition_operand_index or set(indexes) != set(by_index):
            return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_BRANCH_OPERAND_UNSAFE")
        branch_operands = tuple(by_index[index] for index in indexes)
        if (len({item.width_bits for item in branch_operands}) != 1
                or any(item.kind is not SourceOperandKind.REGISTER
                    or item.access is not SourceOperandAccess.INPUT
                    or not item.reads or item.writes or item.width_bits not in {32, 64}
                    or item.early_clobber or item.tied_to_source_operand_index is not None
                    or item.fixed_register_name is not None for item in branch_operands)
                or source_model.memory.reads_memory or source_model.memory.writes_memory or
                source_model.atomic.present or
                (source_model.barrier.present and not (
                    source_model.shell.has_memory_clobber and
                    source_model.barrier.compiler_barrier and
                    not source_model.barrier.hardware_memory_barrier and
                    not source_model.barrier.instruction_serializing and
                    not source_model.barrier.speculation_control))):
            return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_BRANCH_OPERAND_UNSAFE")
        if (authority.lhs_binding !=
                f"operand:{cf.asm_goto_condition_operand_index}" or
                authority.goto_outputs or
                authority.clobbers != tuple(sorted(set(source_model.shell.normalized_clobbers))) or
                authority.memory_effect != ("compiler_barrier" if
                    source_model.shell.has_memory_clobber else "none")):
            return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_SOURCE_INCOMPLETE")
    continuations = tuple(TargetSuccessorContinuation(edge.source_block_address,
        edge.successor_address, edge.edge_kind,
        f"continuation:{edge.source_block_address:x}:{edge.successor_address:x}") for edge in cf.successors)
    labels = []
    for binding in cf.asm_goto_label_bindings:
        if not binding.continuation_id:
            return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_LABEL_BINDINGS_INCOMPLETE")
        labels.append(AsmGotoLabelContract(
            binding.label, binding.continuation_id, binding.continuation_id
        ))
    if cf.has_asm_goto and {item.label for item in labels} != set(source_model.shell.goto_labels):
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_LABEL_BINDINGS_INCOMPLETE")
    if cf.has_asm_goto:
        fallthrough = (() if cf.asm_goto_fallthrough_continuation_id is None
                       else (cf.asm_goto_fallthrough_continuation_id,))
        expected_successors = set(cf.asm_goto_successor_continuation_ids)
        actual_successors = {item.target_continuation_id for item in labels} | set(fallthrough)
        if (len(fallthrough) != 1 or not expected_successors or
                actual_successors != expected_successors or
                len(expected_successors) != len(labels) + 1):
            return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_LABEL_BINDINGS_INCOMPLETE")
        authority = cf.asm_goto_authority
        if (authority is None or len(labels) != 1 or
                authority.taken_label_identity != labels[0].label or
                authority.taken_successor_block != labels[0].target_continuation_id or
                authority.fallthrough_successor_block != fallthrough[0] or
                authority.external_label_index != source_model.shell.goto_edges[0][2]):
            return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_LABEL_BINDINGS_INCOMPLETE")
    else:
        fallthrough = tuple(item.target_continuation_id for item in continuations if item.edge_kind == "fallthrough")
    # Phase 6C does not invent condition ASTs.  Phase 6B must carry an
    # authoritative condition binding into the plan metadata; if it is absent
    # the derived constraints remain usable for proof/selection, but no
    # registered renderer recipe can consume it.
    branch_condition_binding_id = candidate_plan.metadata.get("cfg_branch_condition_binding_id")
    if branch_condition_binding_id is not None and not isinstance(branch_condition_binding_id, str):
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_SOURCE_INCOMPLETE")
    merge_requirements = candidate_plan.metadata.get("cfg_state_merge_requirements", ())
    if (not isinstance(merge_requirements, tuple) or
            not all(isinstance(item, str) and item for item in merge_requirements)):
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_SOURCE_INCOMPLETE")
    if cf.has_asm_goto and merge_requirements:
        return _failure(candidate_plan, "STRUCTURED_CONTROL_FLOW_BRANCH_CONDITION_UNSUPPORTED")
    semantic_contract_id = (
        PREDICATE_CONTRACTS[cf.asm_goto_condition_kind]
        if cf.has_asm_goto else "x86.structured-cfg.explicit.v1"
    )
    contract = StructuredControlFlowContract(continuations, fallthrough, tuple(labels),
        cf.has_asm_goto, cf.has_multiple_exits, False, False,
        semantic_contract_id, branch_condition_binding_id, merge_requirements,
        False, cf.asm_goto_fallthrough_continuation_id,
        cf.asm_goto_successor_continuation_ids, cf.asm_goto_authority)
    flow = TargetControlFlowConstraint(preserve_control_flow=True,
        preserve_asm_goto=cf.has_asm_goto)
    operands = tuple(
        TargetOperandConstraint(
            source_operand_index=branch_operand.source_operand_index,
            role=TargetOperandRole.INPUT,
            allowed_classes=frozenset({TargetOperandClass.GENERAL_REGISTER}),
            required_width_bits=branch_operand.width_bits,
            required_signedness=branch_operand.signedness,
        ) for branch_operand in branch_operands
    )
    return TargetConstraintDerivationResult.succeeded(TargetConstraintModel(plan_id=candidate_plan.plan_id,
        environment=target_environment, structured_control_flow_contract=contract,
        operand_constraints=operands, memory_constraint=TargetMemoryConstraint(
            requires_memory_clobber=source_model.shell.has_memory_clobber,
            requires_compiler_barrier=source_model.shell.has_memory_clobber,
        ),
        control_flow_constraint=flow,
        preserve_volatile=source_model.shell.is_volatile,
        # x86 TEST changes EFLAGS; this explicit target-shell fact is required
        # by both proof and renderer and is never inferred by Phase 6F.
        preserve_cc_clobber=cf.has_asm_goto))
