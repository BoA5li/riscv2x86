from .phase6d_common import PreservationConclusion, SemanticProofReasonCode, finalize, reject


def prove_atomic(r):
    """Proof gate for the concrete x86 lock-atomic contract."""
    c, s = r.constraints, r.source_model
    if c.lrsc_sequence_contract is not None:
        from .lrsc_target import prove
        return prove(r)
    contract = c.x86_atomic_contract
    semantic_id = r.candidate_plan.metadata.get("renderer_semantic_contract_id")
    if contract is None or not isinstance(semantic_id, str):
        return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
    if (contract.semantic_contract_id != semantic_id or
            semantic_id not in r.target_semantic_catalog.semantic_contract_ids or
            contract.kind != s.atomic.kind or
            contract.rmw_operation != s.atomic.rmw_operation or
            contract.object_operand_index != s.atomic.address_operand_index or
            contract.value_operand_index != s.atomic.value_operand_index or
            contract.result_operand_index != s.atomic.result_operand_index or
            contract.width_bits != s.atomic.width_bits or
            contract.alignment_bytes != s.atomic.alignment_bytes or
            contract.result_semantics != s.atomic.result_semantics or
            contract.ordering_before != s.atomic.ordering_before or
            contract.ordering_after != s.atomic.ordering_after or
            contract.atomicity_scope != s.atomic.atomicity_scope or
            contract.address_space_identity != s.atomic.address_space_identity or
            contract.memory_object_identity != s.atomic.memory_object_identity or
            contract.read_effect_identity != s.atomic.read_effect_identity or
            contract.write_effect_identity != s.atomic.write_effect_identity or
            contract.authority_identity != s.atomic.authority_identity or
            contract.arithmetic_relation != s.atomic.arithmetic_relation or
            contract.wraparound_width_bits != s.atomic.wraparound_width_bits):
        return reject(r, SemanticProofReasonCode.BINDING_UNSAFE)
    memory = c.memory_constraint
    if (not contract.requires_lock_semantics or
            not contract.requires_compiler_barrier or
            not contract.requires_hardware_ordering or
            not c.preserve_volatile or not c.preserve_cc_clobber or
            not memory.requires_memory_clobber or
            not memory.requires_compiler_barrier or
            not memory.requires_hardware_barrier or
            not memory.requires_atomic_ordering or
            memory.atomic_success_ordering != s.atomic.success_ordering or
            memory.atomic_failure_ordering != s.atomic.failure_ordering or
            memory.required_atomic_width_bits != s.atomic.width_bits or
            memory.required_alignment_bytes != s.atomic.alignment_bytes):
        return reject(r, SemanticProofReasonCode.ATOMIC_UNPRESERVED)
    if not r.compiler_capabilities.supports_gnu_inline_asm:
        return reject(r, SemanticProofReasonCode.TARGET_CAPABILITY_MISSING)
    return finalize(r, (
        PreservationConclusion.ARCHITECTURE_EQUIVALENT,
        PreservationConclusion.SHELL_PRESERVED,
    ))
def prove_barrier(r):
    c, s = r.constraints, r.source_model
    contract = c.x86_barrier_contract
    semantic_id = r.candidate_plan.metadata.get("renderer_semantic_contract_id")
    if contract is None or not isinstance(semantic_id, str):
        return reject(r, SemanticProofReasonCode.PLAN_CONTRACT_MISSING)
    from .c_module.phase6c_x86_atomic_barrier import ScopedMFenceContract
    from .fence_context import eligible, MFENCE
    if isinstance(contract, ScopedMFenceContract):
        ctx = c.environment.closed_fence_context
        if (not eligible(s, c.environment) or c.environment != r.target_environment
                or semantic_id != MFENCE or contract.route != "full_hardware_fence"
                or not contract.hardware_memory_fence or contract.instruction_serializing
                or ctx.fragment_id != r.fragment_id
                or ctx.scope()["scopeIdentity"] != contract.context_identity):
            return reject(r, SemanticProofReasonCode.BARRIER_UNPRESERVED)
    elif contract.ordering != s.barrier.ordering:
        return reject(r, SemanticProofReasonCode.BARRIER_UNPRESERVED)
    # A fence has a valid zero-operand semantic domain.  Its observable
    # contract is the ordering edge plus the compiler shell; no synthetic
    # scalar binding may be introduced merely to satisfy a generic operand
    # path.
    if (s.operands.operands or c.operand_constraints or
            contract.semantic_contract_id != semantic_id or
            semantic_id not in r.target_semantic_catalog.semantic_contract_ids or
            contract.scope != s.barrier.scope or
            not s.barrier.compiler_barrier or
            not s.shell.has_memory_clobber or
            not contract.compiler_barrier or
            not c.preserve_volatile or
            not c.memory_constraint.requires_compiler_barrier or
            not c.memory_constraint.requires_memory_clobber):
        return reject(r, SemanticProofReasonCode.BARRIER_UNPRESERVED)
    if contract.route == "full_hardware_fence":
        if (not s.barrier.hardware_memory_barrier or
                not c.memory_constraint.requires_hardware_barrier or
                contract.ordering.value != "rw_rw" or
                contract.scope.value != "system"):
            return reject(r, SemanticProofReasonCode.BARRIER_UNPRESERVED)
    elif contract.route == "ordinary_read_order":
        from .fence_semantics import BASE_ORDER_FENCE_CONTRACTS, base_order_covers
        if (not base_order_covers(semantic_id, contract.ordering, contract.scope, c.environment)
                or contract.required_target_feature != BASE_ORDER_FENCE_CONTRACTS[semantic_id][0]
                or s.memory.reads_memory or s.memory.writes_memory
                or s.shell.clobbers != ("memory",) or not s.shell.is_volatile
                or not s.barrier.hardware_memory_barrier or s.barrier.instruction_serializing
                or contract.hardware_memory_fence or contract.instruction_serializing
                or c.memory_constraint.requires_hardware_barrier
                or c.memory_constraint.requires_instruction_serialization):
            return reject(r, SemanticProofReasonCode.BARRIER_UNPRESERVED)
    elif contract.route == "instruction_serialization":
        if (not s.barrier.instruction_serializing or
                not c.memory_constraint.requires_instruction_serialization or
                c.memory_constraint.requires_hardware_barrier):
            return reject(r, SemanticProofReasonCode.BARRIER_UNPRESERVED)
    else:
        return reject(r, SemanticProofReasonCode.UNSUPPORTED_PLAN_KIND)
    if not r.compiler_capabilities.supports_gnu_inline_asm:
        return reject(r, SemanticProofReasonCode.TARGET_CAPABILITY_MISSING)
    return finalize(r,(PreservationConclusion.ARCHITECTURE_EQUIVALENT,PreservationConclusion.SHELL_PRESERVED))
