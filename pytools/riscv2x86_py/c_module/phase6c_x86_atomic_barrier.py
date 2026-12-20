"""Phase 6C-6 x86 atomic and barrier contracts, derived fail-closed."""
from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from ..fence_semantics import (BASE_ORDER_FENCE_CONTRACTS, RW_PAIRS,
                               FenceOrderObligations, access_pairs)
from ..plan_types import TargetLoweringKind, TargetLoweringPlan
from ..source_model import (
    SourceAtomicKind,
    SourceAtomicRmwOperation,
    SourceBarrierScope,
    SourceFenceOrdering,
    SourceMemoryOrdering,
    SourceSemanticModel,
)


class X86AtomicLockMechanism(str, Enum):
    LOCK_PREFIX = "lock_prefix"
    IMPLICIT_XCHG_LOCK = "implicit_xchg_lock"

if TYPE_CHECKING:
    from ..phase6c_constraints import TargetConstraintDerivationResult, TargetEnvironment


@dataclass(frozen=True)
class X86AtomicContract:
    """A renderer-independent atomic contract; not an instruction selection."""
    kind: SourceAtomicKind
    object_operand_index: int
    width_bits: int
    alignment_bytes: int
    success_ordering: SourceMemoryOrdering
    failure_ordering: SourceMemoryOrdering | None
    value_operand_index: int | None
    expected_operand_index: int | None
    desired_operand_index: int | None
    result_operand_index: int | None
    requires_lock_semantics: bool
    requires_compiler_barrier: bool
    requires_hardware_ordering: bool
    required_target_feature: str
    semantic_contract_id: str
    rmw_operation: SourceAtomicRmwOperation | None
    lock_mechanism: X86AtomicLockMechanism | None
    result_semantics: str
    ordering_before: SourceMemoryOrdering
    ordering_after: SourceMemoryOrdering
    atomicity_scope: str
    address_space_identity: str
    memory_object_identity: str
    read_effect_identity: str
    write_effect_identity: str
    authority_identity: str
    arithmetic_relation: str
    wraparound_width_bits: int


@dataclass(frozen=True)
class X86BarrierContract:
    """Compiler and hardware barrier obligations remain explicitly separate."""
    compiler_barrier: bool
    hardware_memory_fence: bool
    ordering: SourceMemoryOrdering | SourceFenceOrdering | None
    scope: SourceBarrierScope | None
    instruction_serializing: bool
    speculation_control: bool
    required_target_feature: str | None
    semantic_contract_id: str
    route: str


@dataclass(frozen=True)
class ScopedMFenceContract(X86BarrierContract):
    # Included in the Phase 6D constraints identity, separately from target order.
    context_identity: str


def _failure(plan: TargetLoweringPlan, name: str, details=None):
    from ..phase6c_constraints import (
        TargetConstraintDerivationResult,
        TargetConstraintReasonCode,
    )
    return TargetConstraintDerivationResult.failure(
        plan_id=plan.plan_id,
        reason_codes=(getattr(TargetConstraintReasonCode, name),),
        details={} if details is None else details,
    )


def _atomic_required_fields_present(atom) -> bool:
    base = (
        atom.complete and atom.kind is not None and atom.width_bits is not None
        and atom.alignment_bytes is not None and atom.address_operand_index is not None
        and atom.success_ordering is not None
    )
    if not base:
        return False
    if atom.kind is SourceAtomicKind.STORE:
        return atom.value_operand_index is not None
    if atom.kind is SourceAtomicKind.READ_MODIFY_WRITE:
        return (atom.rmw_operation is not None and atom.value_operand_index is not None
                and atom.result_operand_index is not None)
    if atom.kind is SourceAtomicKind.COMPARE_EXCHANGE:
        return (atom.expected_operand_index is not None and atom.desired_operand_index is not None
                and atom.result_operand_index is not None and atom.failure_ordering is not None)
    return atom.kind is SourceAtomicKind.LOAD and atom.result_operand_index is not None


def _operand_indexes_exist(source_model: SourceSemanticModel, indexes: tuple[int | None, ...]) -> bool:
    available = {operand.source_operand_index for operand in source_model.operands.operands}
    return all(index is None or index in available for index in indexes)


_LOCK_RMW_CONTRACTS = {
    SourceAtomicRmwOperation.FETCH_ADD: (
        "x86.gnu-att.atomic.lock-xadd.u32-u64.seq-cst.v1",
        X86AtomicLockMechanism.LOCK_PREFIX,
    ),
    SourceAtomicRmwOperation.EXCHANGE: (
        "x86.gnu-att.atomic.xchg.u32-u64.seq-cst.v1",
        X86AtomicLockMechanism.IMPLICIT_XCHG_LOCK,
    ),
}


def _derive_lock_rmw_contract(source_model, candidate_plan, atom):
    """Derive the narrow no-temporary lock-RMW form or reject.

    The current renderer contract can only preserve an old-value result when
    the source explicitly binds the RMW input and result to the same
    read-write C lvalue.  Distinct value/result operands need an approved
    structured temporary recipe and therefore remain needs-route.
    """
    from ..phase6c_constraints import TargetOperandClass, TargetOperandConstraint, TargetOperandRole
    from ..source_model import SourceOperandAccess
    if atom.kind is not SourceAtomicKind.READ_MODIFY_WRITE or atom.rmw_operation not in _LOCK_RMW_CONTRACTS:
        return _failure(candidate_plan, "X86_ATOMIC_ORDERING_UNSUPPORTED", {"expected": "registered_rmw_operation"})
    if atom.width_bits not in {32, 64} or atom.alignment_bytes < atom.width_bits // 8:
        return _failure(candidate_plan, "X86_ATOMIC_FACTS_INCOMPLETE", {"expected": "naturally_aligned_u32_or_u64"})
    if atom.success_ordering is not SourceMemoryOrdering.SEQ_CST or atom.failure_ordering is not None:
        return _failure(candidate_plan, "X86_ATOMIC_ORDERING_UNSUPPORTED", {
            "expected": "seq_cst_rmw_without_failure_order",
            "ordering_policy": "exact-only",
            "stronger_ordering_refinement": "not-approved",
        })
    if (atom.result_semantics != "old_value" or
            atom.ordering_before is not SourceMemoryOrdering.SEQ_CST or
            atom.ordering_after is not SourceMemoryOrdering.SEQ_CST or
            atom.atomicity_scope != "system" or
            atom.address_space_identity != "riscv.default-data-address-space" or
            not atom.memory_object_identity or not atom.read_effect_identity or
            not atom.write_effect_identity or not atom.authority_identity or
            atom.wraparound_width_bits != atom.width_bits or
            atom.arithmetic_relation not in {"add_mod_2n", "exchange"}):
        return _failure(candidate_plan, "X86_ATOMIC_FACTS_INCOMPLETE", {
            "expected": "typed_object_scope_ordering_and_old_value_relation",
        })
    if atom.value_operand_index != atom.result_operand_index:
        return _failure(candidate_plan, "X86_ATOMIC_FACTS_INCOMPLETE", {"expected": "read_write_value_result_binding"})
    by_index = {op.source_operand_index: op for op in source_model.operands.operands}
    address = by_index.get(atom.address_operand_index)
    value = by_index.get(atom.value_operand_index)
    if (address is None or value is None or address.address is None or
            not address.address.provenance_known or
            address.address.alignment_bytes is None or
            address.address.alignment_bytes < atom.width_bits // 8 or
            address.expression is None or not address.expression.c_type_id or
            value.access is not SourceOperandAccess.READ_WRITE or
            value.expression is None or value.lvalue is None or
            not value.lvalue.is_modifiable or
            value.width_bits != atom.width_bits):
        return _failure(candidate_plan, "X86_ATOMIC_FACTS_INCOMPLETE", {"expected": "typed_address_and_read_write_value"})
    semantic_id, mechanism = _LOCK_RMW_CONTRACTS[atom.rmw_operation]
    if candidate_plan.metadata.get("renderer_semantic_contract_id") != semantic_id:
        return _failure(candidate_plan, "X86_ATOMIC_ORDERING_UNSUPPORTED", {"expected_semantic_contract_id": semantic_id})
    operands = (
        TargetOperandConstraint(
            value.source_operand_index, TargetOperandRole.READ_WRITE,
            frozenset({TargetOperandClass.GENERAL_REGISTER}),
            required_width_bits=atom.width_bits,
            required_signedness=value.signedness,
        ),
        TargetOperandConstraint(
            address.source_operand_index, TargetOperandRole.READ_WRITE,
            frozenset({TargetOperandClass.MEMORY}),
        ),
    )
    return (semantic_id, mechanism, operands)


def derive_x86_atomic_constraints(source_model: SourceSemanticModel, candidate_plan: TargetLoweringPlan, target_environment: "TargetEnvironment") -> "TargetConstraintDerivationResult":
    """Derive an atomic contract without treating clobbers as ordering proof."""
    from ..phase6c_constraints import TargetConstraintModel, TargetMemoryConstraint, TargetControlFlowConstraint, TargetConstraintDerivationResult
    if candidate_plan.kind is not TargetLoweringKind.X86_ATOMIC:
        return _failure(candidate_plan, "X86_ATOMIC_PLAN_KIND_MISMATCH")
    if (not source_model.operands.complete or not source_model.operation.complete
            or source_model.operation.has_control_flow or source_model.operation.has_call
            or source_model.operation.has_return is not False):
        return _failure(candidate_plan, "X86_ATOMIC_SOURCE_INCOMPLETE")
    atom = source_model.atomic
    if not atom.present or not _atomic_required_fields_present(atom):
        return _failure(candidate_plan, "X86_ATOMIC_FACTS_INCOMPLETE")
    if not _operand_indexes_exist(source_model, (atom.address_operand_index, atom.value_operand_index,
            atom.expected_operand_index, atom.desired_operand_index, atom.result_operand_index)):
        return _failure(candidate_plan, "X86_ATOMIC_FACTS_INCOMPLETE")
    if "x86:atomic" not in target_environment.available_features or not target_environment.supports_gnu_inline_asm:
        return _failure(candidate_plan, "X86_ATOMIC_FEATURE_UNAVAILABLE", {"feature": "x86:atomic_and_gnu_inline_asm"})
    derived = _derive_lock_rmw_contract(source_model, candidate_plan, atom)
    if not isinstance(derived, tuple):
        return derived
    semantic_id, mechanism, operand_constraints = derived
    contract = X86AtomicContract(atom.kind, atom.address_operand_index, atom.width_bits, atom.alignment_bytes,
        atom.success_ordering, atom.failure_ordering, atom.value_operand_index, atom.expected_operand_index,
        atom.desired_operand_index, atom.result_operand_index, True, True, True, "x86:atomic",
        semantic_id, atom.rmw_operation, mechanism, atom.result_semantics,
        atom.ordering_before, atom.ordering_after, atom.atomicity_scope,
        atom.address_space_identity, atom.memory_object_identity,
        atom.read_effect_identity, atom.write_effect_identity,
        atom.authority_identity, atom.arithmetic_relation,
        atom.wraparound_width_bits)
    memory = TargetMemoryConstraint(requires_memory_clobber=True, requires_atomic_ordering=True,
        requires_compiler_barrier=True, requires_hardware_barrier=True,
        atomic_success_ordering=atom.success_ordering, atomic_failure_ordering=atom.failure_ordering,
        required_atomic_width_bits=atom.width_bits, required_alignment_bytes=atom.alignment_bytes)
    return TargetConstraintDerivationResult.succeeded(TargetConstraintModel(plan_id=candidate_plan.plan_id,
        environment=target_environment, operand_constraints=operand_constraints,
        x86_atomic_contract=contract, memory_constraint=memory,
        control_flow_constraint=TargetControlFlowConstraint(), preserve_volatile=True,
        preserve_cc_clobber=True))


def derive_x86_barrier_constraints(source_model: SourceSemanticModel, candidate_plan: TargetLoweringPlan, target_environment: "TargetEnvironment") -> "TargetConstraintDerivationResult":
    """Derive explicit barrier obligations; never infer an mfence mapping."""
    from ..phase6c_constraints import TargetConstraintModel, TargetMemoryConstraint, TargetControlFlowConstraint, TargetConstraintDerivationResult
    if candidate_plan.kind is not TargetLoweringKind.X86_BARRIER:
        return _failure(candidate_plan, "X86_BARRIER_PLAN_KIND_MISMATCH")
    if (not source_model.operation.complete or not source_model.barrier.complete
            or source_model.operation.has_control_flow or source_model.operation.has_call
            or source_model.operation.has_return is not False):
        return _failure(candidate_plan, "X86_BARRIER_SOURCE_INCOMPLETE")
    barrier = source_model.barrier
    if source_model.memory.has_unknown_barrier or not barrier.present:
        return _failure(candidate_plan, "X86_BARRIER_UNKNOWN")
    # Instruction-stream synchronization is distinct from serialization and
    # must not fall back to mfence (e.g. RISC-V fence.i != x86 mfence).
    if source_model.memory.has_instruction_barrier:
        return _failure(candidate_plan, "X86_BARRIER_INSTRUCTION_STREAM_UNSUPPORTED")
    if barrier.speculation_control:
        return _failure(candidate_plan, "X86_BARRIER_INSTRUCTION_STREAM_UNSUPPORTED")
    if source_model.atomic.present or (not barrier.compiler_barrier and not barrier.hardware_memory_barrier):
        return _failure(candidate_plan, "X86_BARRIER_SEMANTICS_UNSUPPORTED")
    if barrier.hardware_memory_barrier and (barrier.ordering is None or barrier.scope is None):
        return _failure(candidate_plan, "X86_BARRIER_SEMANTICS_UNSUPPORTED")
    if not target_environment.supports_gnu_inline_asm:
        return _failure(candidate_plan, "X86_BARRIER_FEATURE_UNAVAILABLE", {"feature": "gnu_inline_asm"})

    semantic_id = candidate_plan.metadata.get("renderer_semantic_contract_id")
    if semantic_id in BASE_ORDER_FENCE_CONTRACTS:
        domain, guaranteed_pairs = BASE_ORDER_FENCE_CONTRACTS[semantic_id]
        deployment_declared = domain in target_environment.available_features
        target_applicable = (deployment_declared and target_environment.compiler_family == "gnu"
                             and barrier.scope is SourceBarrierScope.SYSTEM)
        shell_applicable = (not source_model.memory.reads_memory and not source_model.memory.writes_memory
                            and barrier.hardware_memory_barrier and not barrier.instruction_serializing
                            and source_model.shell.is_volatile and source_model.shell.clobbers == ("memory",))
        if not isinstance(barrier.ordering, SourceFenceOrdering):
            return _failure(candidate_plan, "X86_BARRIER_SEMANTICS_UNSUPPORTED",
                            {"reason": "ordinary-wb-fence-contract-unproved"})
        order = FenceOrderObligations(access_pairs(barrier.ordering), guaranteed_pairs,
                                      target_applicable and shell_applicable)
        if not order.covers:
            return _failure(candidate_plan, "X86_BARRIER_SEMANTICS_UNSUPPORTED", {
                "reason": "ordinary-wb-fence-contract-unproved",
                "fenceCandidateDisposition": "proof-required",
                "requiredDeployment": domain,
                "deploymentDeclared": deployment_declared,
                "compilerShellApplicable": shell_applicable,
                **order.details(),
                "pairsCoveredByTargetOrderUnderDeployment": json.dumps([
                    pair for pair in order.required
                    if pair in guaranteed_pairs and target_applicable and shell_applicable
                ]),
            })
        contract = X86BarrierContract(True, False, barrier.ordering, barrier.scope,
            False, False, domain, semantic_id, "ordinary_read_order")
        memory = TargetMemoryConstraint(requires_memory_clobber=True,
            requires_compiler_barrier=True, barrier_scope=barrier.scope)
    elif barrier.instruction_serializing:
        semantic_id = "x86.gnu-att.serialize.instruction-serialization.v1"
        feature, route = "x86:serialize", "instruction_serialization"
        if (candidate_plan.metadata.get("renderer_semantic_contract_id") != semantic_id or
                feature not in target_environment.available_features):
            return _failure(candidate_plan, "X86_BARRIER_FEATURE_UNAVAILABLE", {"feature": feature})
        contract = X86BarrierContract(True, False, barrier.ordering, barrier.scope,
            True, False, feature, semantic_id, route)
        memory = TargetMemoryConstraint(requires_memory_clobber=True,
            requires_compiler_barrier=True, requires_instruction_serialization=True,
            barrier_scope=barrier.scope)
    else:
        # The registered target is the full SYSTEM R/W fence. A complete
        # directional source contract does not establish target equivalence.
        from ..fence_context import eligible, MFENCE
        scoped = (semantic_id == MFENCE and isinstance(barrier.ordering, SourceFenceOrdering)
                  and eligible(source_model, target_environment))
        if (isinstance(barrier.ordering, SourceFenceOrdering)
                and barrier.ordering is not SourceFenceOrdering.RW_RW and not scoped):
            details = {
                "reason": "directional-fence-target-equivalence-unproven",
                "sourceOrdering": barrier.ordering.value,
            }
            if candidate_plan.metadata.get("renderer_semantic_contract_id") == "x86.gnu-att.mfence.ordinary-rw.v2":
                order = FenceOrderObligations(
                    access_pairs(barrier.ordering), RW_PAIRS,
                    (barrier.hardware_memory_barrier
                     and barrier.scope is SourceBarrierScope.SYSTEM
                     and "x86:hardware_fence" in target_environment.available_features),
                )
                details.update(order.details())
                details["fenceCandidateDisposition"] = "proof-required"
            return _failure(candidate_plan, "X86_BARRIER_SEMANTICS_UNSUPPORTED", details)
        semantic_id = "x86.gnu-att.mfence.ordinary-rw.v2"
        feature, route = "x86:hardware_fence", "full_hardware_fence"
        if (not barrier.hardware_memory_barrier or
                (barrier.ordering is not SourceFenceOrdering.RW_RW and not scoped) or
                barrier.scope is not SourceBarrierScope.SYSTEM):
            return _failure(candidate_plan, "X86_BARRIER_SEMANTICS_UNSUPPORTED", {"expected": "system_ordinary_rw_fence"})
        if (candidate_plan.metadata.get("renderer_semantic_contract_id") != semantic_id or
                feature not in target_environment.available_features):
            return _failure(candidate_plan, "X86_BARRIER_FEATURE_UNAVAILABLE", {"feature": feature})
        if scoped:
            contract = ScopedMFenceContract(True, True, SourceFenceOrdering.RW_RW, barrier.scope,
                False, False, feature, semantic_id, route,
                target_environment.closed_fence_context.scope()["scopeIdentity"])
        else:
            contract = X86BarrierContract(True, True, barrier.ordering, barrier.scope,
                False, False, feature, semantic_id, route)
        memory = TargetMemoryConstraint(requires_memory_clobber=True,
            requires_compiler_barrier=True, requires_hardware_barrier=True,
            barrier_scope=barrier.scope)
    return TargetConstraintDerivationResult.succeeded(TargetConstraintModel(plan_id=candidate_plan.plan_id,
        environment=target_environment, x86_barrier_contract=contract, memory_constraint=memory,
        control_flow_constraint=TargetControlFlowConstraint(), preserve_volatile=True))
