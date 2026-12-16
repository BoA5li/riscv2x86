from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Tuple
from .source_model import SourceSemanticModel
from .privileged_state_analysis import PrivilegedSemanticClass
from .privileged_runtime_contracts import (
    PrivilegedEnvironmentRouteKind,
    privileged_environment_route_kind,
)

from .plan_types import (
    PlanPriorityTier,
    PlanRequirement,
    TargetLoweringFamily,
    TargetLoweringKind,
    TargetLoweringPlan,
)


@dataclass(frozen=True)
class Phase6BCandidateFacts:
    """
    Phase 6B candidate generation 所需的、已经由 SourceSemanticModel
    归纳完成的语义事实。

    重要边界：

      * 本对象不保存 rendered asm、GNU asm constraint 或 proof result；
      * 本对象不是 Phase 6D approval result；
      * 所有 bool 均应来自 SourceSemanticModel 的 authoritative semantic
        analysis，而不是 candidate generator 的文本猜测；
      * 不确定状态必须显式编码为 False / unknown 对应字段，而不是默认
        乐观地视为安全。

    SourceSemanticModel 可通过属性：

        source_model.phase6b_candidate_facts

    暴露本对象。
    """

    # ------------------------------------------------------------------
    # 全局模型状态与 fail-closed 状态。
    # ------------------------------------------------------------------

    # SourceSemanticModel 是否已完成并通过 Phase 6B 所依赖的一致性检查。
    model_is_consistent: bool

    # 是否存在明确要求 Phase 6B 不生成任何 candidate 的全局状态。
    has_global_fail_closed_state: bool

    # 是否存在 opaque / unmodelled / parser-recovery / ambiguous semantics。
    has_opaque_semantics: bool
    has_unmodelled_semantics: bool

    # Source-level operand binding、operand width、memory effect 等是否完整。
    operand_bindings_are_authoritative: bool
    operand_widths_are_authoritative: bool

    # ------------------------------------------------------------------
    # Target / microarchitecture 分类。
    # ------------------------------------------------------------------

    # 当前 candidate generation 是否允许产生 x86-specific plan。
    target_is_x86: bool

    # microarchitecture 分类是否已知。False 表示 unknown microarch。
    microarch_classification_is_known: bool

    # 当前 source asm 是否具有 microarchitecture-sensitive intent。
    has_microarch_sensitive_semantics: bool

    # ------------------------------------------------------------------
    # ABI、stack、frame。
    # ------------------------------------------------------------------

    has_stack_sensitive_semantics: bool
    has_frame_sensitive_semantics: bool
    has_required_helper_semantics: bool
    helper_runtime_contract_id: str | None

    # ------------------------------------------------------------------
    # CFG、call、return、branch、asm-goto。
    # ------------------------------------------------------------------

    has_control_flow_semantics: bool
    has_asm_goto_semantics: bool
    has_call_semantics: bool
    has_return_semantics: bool
    has_branch_semantics: bool
    has_proven_local_branch_select: bool
    has_proven_local_unconditional_jump: bool
    asm_goto_condition_kind: str | None
    asm_goto_condition_operand_index: int | None

    # ------------------------------------------------------------------
    # Atomic、barrier、memory。
    # ------------------------------------------------------------------

    has_atomic_semantics: bool
    has_barrier_semantics: bool

    # 非 atomic 的 memory read / write / memory clobber effect。
    has_non_atomic_memory_semantics: bool

    # ------------------------------------------------------------------
    # Shell 分类。
    # ------------------------------------------------------------------

    # source asm shell / dialect classification 是否确定。
    shell_semantics_are_known: bool

    # True 代表 candidate 可将 source 视为 shell-neutral。
    #
    # shell_semantics_are_known 为 False 时，本值必须为 False。
    is_shell_neutral: bool

    # ------------------------------------------------------------------
    # C lowering eligibility。
    # ------------------------------------------------------------------

    # source-level C semantics 是否可被证明为 defined C semantics。
    c_semantics_are_defined: bool

    # 该 source 是否已经被 SemanticModel 判定为可表达为 pure C expression。
    #
    # 即使此项为 True，candidate plan 仍只表达“候选”；Phase 6D 必须继续
    # 验证实际 operand binding、width、side effect 和 ordering。
    c_expression_eligible: bool

    # 是否可表达为 structured C statement/block。
    c_structured_eligible: bool

    # Added after the original required fields so external test fixtures and
    # adapters remain source-compatible while defaulting conservatively.
    has_private_balanced_stack_frame: bool = False
    requires_whole_function_abi_lowering: bool = False
    has_stack_address_rebinding_eligibility: bool = False
    has_virtual_private_frame_eligibility: bool = False
    has_exact_abi_wrapper_eligibility: bool = False
    # Compiler-shell obligation.  This is deliberately not an implicit ISA
    # state fact: it tells candidate generation whether a target route whose
    # own instructions do not modify flags must nevertheless carry the source
    # GNU ``"cc"`` clobber through proof and rendering.
    requires_cc_clobber_preservation: bool = False
    asm_goto_authority_complete: bool = False

    def __post_init__(self) -> None:
        for field_name, value in self.__dict__.items():
            if field_name in {
                "helper_runtime_contract_id",
                "asm_goto_condition_kind",
                "asm_goto_condition_operand_index",
            }:
                # These are optional structured source facts.  They are not
                # boolean eligibility flags: ordinary non-asm-goto fragments
                # correctly carry ``None`` for both fields.
                continue
            if not isinstance(value, bool):
                raise TypeError(
                    "Phase6BCandidateFacts."
                    f"{field_name} must be bool, got "
                    f"{type(value).__name__}"
                )

        if (
            self.helper_runtime_contract_id is not None
            and (
                not isinstance(self.helper_runtime_contract_id, str)
                or not self.helper_runtime_contract_id
            )
        ):
            raise TypeError(
                "helper_runtime_contract_id must be a non-empty string or None"
            )

        if (
            self.asm_goto_condition_kind is not None
            and (
                not isinstance(self.asm_goto_condition_kind, str)
                or not self.asm_goto_condition_kind
            )
        ):
            raise TypeError(
                "asm_goto_condition_kind must be a non-empty string or None"
            )
        if (
            self.asm_goto_condition_operand_index is not None
            and (
                isinstance(self.asm_goto_condition_operand_index, bool)
                or not isinstance(self.asm_goto_condition_operand_index, int)
                or self.asm_goto_condition_operand_index < 0
            )
        ):
            raise TypeError(
                "asm_goto_condition_operand_index must be a non-negative int or None"
            )
        if (
            (self.asm_goto_condition_kind is None)
            != (self.asm_goto_condition_operand_index is None)
        ):
            raise ValueError(
                "asm-goto condition kind and operand index must be present together"
            )

        if (
            not self.shell_semantics_are_known
            and self.is_shell_neutral
        ):
            raise ValueError(
                "is_shell_neutral cannot be True when "
                "shell_semantics_are_known is False"
            )

        if (
            self.c_expression_eligible
            and not self.c_semantics_are_defined
        ):
            raise ValueError(
                "c_expression_eligible requires "
                "c_semantics_are_defined"
            )

        if (
            self.c_expression_eligible
            and not self.is_shell_neutral
        ):
            raise ValueError(
                "c_expression_eligible requires shell-neutral semantics"
            )

    @property
    def requires_microarch_specialization(self) -> bool:
        """
        unknown microarch 与明确 microarch-sensitive intent 都不能落入
        generic C-expression / generic register-only 路径。
        """
        return (
            not self.microarch_classification_is_known
            or self.has_microarch_sensitive_semantics
        )

    @property
    def is_stack_or_frame_sensitive(self) -> bool:
        return (
            self.has_stack_sensitive_semantics
            or self.has_frame_sensitive_semantics
        )

    @property
    def requires_control_flow_lowering(self) -> bool:
        return any(
            (
                self.has_control_flow_semantics,
                self.has_asm_goto_semantics,
                self.has_call_semantics,
                self.has_return_semantics,
                self.has_branch_semantics,
            )
        )



def _facts_from(
    source_model: SourceSemanticModel,
) -> Phase6BCandidateFacts:
    """
    不从 raw asm text、mnemonic 或 GNU asm template 推测语义。

    Phase 6B 只消费 SourceSemanticModel 已经归纳出的 authoritative facts。
    缺失事实是模型集成错误，不应被默默转换成乐观 candidate。
    """
    try:
        facts = source_model.phase6b_candidate_facts
    except AttributeError as exc:
        raise TypeError(
            "SourceSemanticModel must expose "
            "phase6b_candidate_facts: Phase6BCandidateFacts"
        ) from exc

    if not isinstance(facts, Phase6BCandidateFacts):
        raise TypeError(
            "source_model.phase6b_candidate_facts must be "
            "Phase6BCandidateFacts, got "
            f"{type(facts).__name__}"
        )

    return facts


def _has_global_fail_closed_state(
    facts: Phase6BCandidateFacts,
) -> bool:
    """
    这些状态下返回空 tuple，而不是猜测性地生成 UNSUPPORTED 以外的 plan。

    空 candidate set 的含义是：Phase 6B 尚不具备安全生成任何 lowering
    candidate 的前提。调用方应保留 source、报告诊断，或进入项目定义的
    fail-closed fallback。
    """
    return any(
        (
            not facts.model_is_consistent,
            facts.has_global_fail_closed_state,
            facts.has_opaque_semantics,
            facts.has_unmodelled_semantics,
            not facts.operand_bindings_are_authoritative,
            not facts.operand_widths_are_authoritative,
            not facts.shell_semantics_are_known,
        )
    )


def candidate_generation_blockers(
    source_model: SourceSemanticModel,
) -> tuple[str, ...]:
    """Project the typed Phase-6B global gate into stable diagnostics."""
    facts = _facts_from(source_model)
    checks = (
        (not facts.model_is_consistent, "phase6b.source-model-inconsistent"),
        (facts.has_global_fail_closed_state, "phase6b.global-fail-closed-state"),
        (facts.has_opaque_semantics, "phase6b.opaque-semantics"),
        (facts.has_unmodelled_semantics, "phase6b.unmodelled-semantics"),
        (not facts.operand_bindings_are_authoritative,
         "phase6b.operand-bindings-not-authoritative"),
        (not facts.operand_widths_are_authoritative,
         "phase6b.operand-widths-not-authoritative"),
        (not facts.shell_semantics_are_known,
         "phase6b.shell-semantics-unknown"),
    )
    return tuple(sorted(code for blocked, code in checks if blocked))


def _plan(
    *,
    plan_id: str,
    kind: TargetLoweringKind,
    family: TargetLoweringFamily,
    priority_tier: PlanPriorityTier,
    deterministic_rank: int,
    required_features: frozenset[str] = frozenset(),
    requirements: frozenset[PlanRequirement] = frozenset(),
    metadata: Mapping[str, object] | None = None,
    rationale: Tuple[str, ...] = (),
    reason_codes: Tuple[str, ...] = (),
) -> TargetLoweringPlan:
    """
    Phase 6B plan construction 的唯一入口。

    注意 metadata 仅保存 structured semantic strategy data，绝不保存：

      * asm template / mnemonic / rendered C 或 asm；
      * GNU asm outputs / inputs / clobbers；
      * target constraints；
      * register allocation；
      * approval / proof result。
    """
    return TargetLoweringPlan(
        plan_id=plan_id,
        kind=kind,
        family=family,
        priority_tier=priority_tier,
        deterministic_rank=deterministic_rank,
        required_features=required_features,
        requirements=requirements,
        metadata={} if metadata is None else metadata,
        rationale=rationale,
        reason_codes=reason_codes,
    )


def _unsupported_candidate(
    *,
    reason_code: str,
    rationale: str,
) -> TargetLoweringPlan:
    """
    用于“模型已知但当前 Phase 6B 没有安全 lowering family”的情形。

    这不是 approved plan，也不应被 Phase 6E 当作可选最终 lowering。
    """
    return _plan(
        plan_id=f"unsupported.{reason_code}",
        kind=TargetLoweringKind.UNSUPPORTED,
        family=TargetLoweringFamily.UNSUPPORTED,
        priority_tier=PlanPriorityTier.UNSUPPORTED,
        deterministic_rank=0,
        metadata={
            "unsupported_category": reason_code,
        },
        rationale=(rationale,),
        reason_codes=(reason_code,),
    )


def _x86_requirements(
    *,
    preserve_memory: bool = False,
    preserve_cc: bool = False,
    preserve_microarch: bool = False,
) -> frozenset[PlanRequirement]:
    requirements = {
        PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
        PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
        PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
    }

    if preserve_memory:
        requirements.add(PlanRequirement.PRESERVE_MEMORY_CLOBBER)

    if preserve_cc:
        requirements.add(PlanRequirement.PRESERVE_CC_CLOBBER)

    if preserve_microarch:
        requirements.add(PlanRequirement.PRESERVE_MICROARCH_INTENT)

    return frozenset(requirements)


def _generate_microarch_candidates(
    facts: Phase6BCandidateFacts,
) -> list[TargetLoweringPlan]:
    """
    microarch-sensitive 或 unknown-microarch source 不得生成 generic C plan。

    当前 TargetLoweringPlan 的 PlanRequirement 尚未提供专门的
    PRESERVE_ASM_SHELL_SEMANTICS requirement，因此 shell-aware source 不在
    此处猜测性 lower；shell-neutral 的 microarch-sensitive source 仅生成
    target-specific candidate，交给 6C/6D 推导约束与证明。
    """
    if not facts.target_is_x86:
        return [
            _unsupported_candidate(
                reason_code="microarch-specialization-non-x86",
                rationale=(
                    "Microarchitecture-sensitive or unknown-microarchitecture "
                    "semantics require a target-specific lowering family."
                ),
            )
        ]

    return [
        _plan(
            plan_id="x86.microarch.specialized-inline-asm",
            kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
            family=TargetLoweringFamily.X86_INLINE_ASM,
            priority_tier=PlanPriorityTier.X86_INLINE_ASM,
            deterministic_rank=10,
            required_features=frozenset({"target:x86"}),
            requirements=_x86_requirements(
                preserve_memory=facts.has_non_atomic_memory_semantics,
                preserve_cc=True,
                preserve_microarch=True,
            ),
            metadata={
                "strategy": "microarch_specialized",
                "microarch_classification_known": (
                    facts.microarch_classification_is_known
                ),
            },
            rationale=(
                "Generic C lowering is excluded because source semantics "
                "carry microarchitecture-sensitive intent or the "
                "microarchitecture classification is unknown.",
            ),
            reason_codes=("microarch-specialization-required",),
        )
    ]


def _generate_abi_aware_candidates(
    facts: Phase6BCandidateFacts,
) -> list[TargetLoweringPlan]:
    """
    stack/frame-sensitive source 不允许落回 generic register-only lowering。
    """
    return [
        _plan(
            plan_id="helper.abi-aware-stack-frame",
            kind=TargetLoweringKind.HELPER_CALL,
            family=TargetLoweringFamily.HELPER,
            priority_tier=PlanPriorityTier.HELPER,
            deterministic_rank=10,
            requirements=frozenset(
                {
                    PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                    PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                    PlanRequirement.PRESERVE_STACK_FRAME,
                    PlanRequirement.PROVE_HELPER_ABI_CONTRACT,
                    PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
                }
            ),
            metadata={
                "strategy": (
                    "virtual_private_stack_frame"
                    if facts.has_private_balanced_stack_frame
                    else "abi_aware_helper"
                ),
                "stack_sensitive": facts.has_stack_sensitive_semantics,
                "frame_sensitive": facts.has_frame_sensitive_semantics,
                "host_stack_pointer_mutation_forbidden": True,
            },
            rationale=(
                "Stack/frame-sensitive semantics require an explicit helper "
                "ABI contract and may not be lowered through generic C or "
                "generic register-only inline asm paths.",
            ),
            reason_codes=("stack-or-frame-sensitive",),
        )
    ]


def _generate_stack_address_rebinding_candidates(facts: Phase6BCandidateFacts) -> list[TargetLoweringPlan]:
    if not facts.has_stack_address_rebinding_eligibility:
        return [_unsupported_candidate(reason_code="stack-address-rebinding-facts-incomplete", rationale="ADDRESS_ONLY stack accesses need authoritative complete C-object bindings.")]
    return [_plan(plan_id="stack-rebind.c.scalar-load-store.v1", kind=TargetLoweringKind.STACK_ADDRESS_REBINDING,
        family=TargetLoweringFamily.STACK_ADDRESS_REBINDING, priority_tier=PlanPriorityTier.STACK_ADDRESS_REBINDING,
        deterministic_rank=10, requirements=frozenset({PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
            PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS, PlanRequirement.AUTHORITATIVE_STACK_ACCESS_BINDINGS,
            PlanRequirement.PRESERVE_STACK_LAYOUT, PlanRequirement.PRESERVE_STACK_ALIGNMENT,
            PlanRequirement.PROVE_NO_STACK_ADDRESS_ESCAPE, PlanRequirement.PROVE_NO_HOST_STACK_POINTER_MUTATION,
            PlanRequirement.PROVE_STACK_OBJECT_BOUNDS, PlanRequirement.PROVE_DEFINED_C_SEMANTICS}),
        metadata={"strategy": "stack_address_rebinding", "renderer_semantic_contract_id": "stack-rebind.c.scalar-load-store.v1", "host_stack_pointer_mutation_forbidden": True},
        rationale=("Every logical stack access is bound to one authoritative, non-escaping C object.",),
        reason_codes=("stack-address-rebinding-candidate",))]


def _generate_registered_helper_candidates(facts: Phase6BCandidateFacts) -> list[TargetLoweringPlan]:
    """Generate only an exact source-declared runtime helper candidate."""
    contract_id = facts.helper_runtime_contract_id
    if not facts.has_required_helper_semantics or contract_id is None:
        return []
    return [_plan(
        plan_id="helper." + contract_id,
        kind=TargetLoweringKind.HELPER_CALL,
        family=TargetLoweringFamily.HELPER,
        priority_tier=PlanPriorityTier.HELPER,
        deterministic_rank=5,
        required_features=frozenset({"runtime:" + contract_id}),
        requirements=frozenset({
            PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
            PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
            PlanRequirement.PROVE_HELPER_ABI_CONTRACT,
            PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
        }),
        metadata={
            "strategy": "registered_runtime_helper",
            "renderer_semantic_contract_id": "helper." + contract_id,
        },
        rationale=("SourceSemanticModel explicitly requires this registered helper semantic family.",),
        reason_codes=("registered-helper-candidate",),
    )]

def _generate_virtual_private_frame_candidates(facts: Phase6BCandidateFacts) -> list[TargetLoweringPlan]:
    if not facts.has_virtual_private_frame_eligibility:
        return [_unsupported_candidate(reason_code="virtual-private-frame-facts-incomplete", rationale="Balanced stack adjustment lacks a closed private-frame proof.")]
    return [_plan(plan_id="virtual-private-frame.c.scalar-v1", kind=TargetLoweringKind.VIRTUAL_PRIVATE_FRAME,
        family=TargetLoweringFamily.VIRTUAL_PRIVATE_FRAME, priority_tier=PlanPriorityTier.VIRTUAL_PRIVATE_FRAME,
        deterministic_rank=20, requirements=frozenset({PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
            PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,PlanRequirement.PROVE_STATIC_BALANCED_PRIVATE_FRAME,
            PlanRequirement.PROVE_FRAME_LAYOUT_COMPLETE,PlanRequirement.PROVE_FRAME_ACCESS_BOUNDS,
            PlanRequirement.PROVE_PRIVATE_FRAME_INITIALIZATION,PlanRequirement.PROVE_NO_STACK_ADDRESS_ESCAPE,
            PlanRequirement.PROVE_NO_REAL_STACK_IDENTITY,PlanRequirement.PROVE_NO_EXPLICIT_HOST_STACK_POINTER_MUTATION,
            PlanRequirement.PROVE_PRIVATE_FRAME_VALUE_FLOW,PlanRequirement.PRESERVE_PRIVATE_FRAME_ALIGNMENT,
            PlanRequirement.PROVE_DEFINED_C_SEMANTICS}), metadata={"strategy":"virtual_private_frame",
            "renderer_semantic_contract_id":"virtual-private-frame.c.scalar-v1"},
        rationale=("Static private frame has complete layout, initialization and value-flow proofs.",),
        reason_codes=("virtual-private-frame-candidate",))]


def _generate_cfg_candidates(
    facts: Phase6BCandidateFacts,
) -> list[TargetLoweringPlan]:
    if facts.has_asm_goto_semantics and not facts.asm_goto_authority_complete:
        return [_unsupported_candidate(
            reason_code="asm-goto-control-flow-authority-incomplete",
            rationale=("An asm-goto route requires a closed AST/CFG/decoder "
                       "authority; template spelling is not admissible evidence."),
        )]
    if facts.has_proven_local_branch_select:
        return [_plan(
            plan_id="x86.local-branch-select",
            kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
            family=TargetLoweringFamily.X86_INLINE_ASM,
            priority_tier=PlanPriorityTier.X86_INLINE_ASM,
            deterministic_rank=35,
            required_features=frozenset({"x86:gpr_inline_asm"}),
            requirements=frozenset({
                PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                PlanRequirement.PRESERVE_CONTROL_FLOW,
                PlanRequirement.PRESERVE_CC_CLOBBER,
                PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
            }),
            metadata={
                "strategy": "x86_local_branch_select_inline_asm",
                "renderer_semantic_contract_id":
                    "x86.gnu-att.local-branch-select.compare.u32-u64.v1",
            },
            rationale=("A canonical local two-way compare/select CFG has a "
                       "registered proof-bound x86 inline-asm route.",),
            reason_codes=("x86-local-branch-select-candidate",),
        )]
    if facts.has_proven_local_unconditional_jump:
        requirements = {
            PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
            PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
            PlanRequirement.PRESERVE_CONTROL_FLOW,
            PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
        }
        if facts.requires_cc_clobber_preservation:
            requirements.add(PlanRequirement.PRESERVE_CC_CLOBBER)
        return [_plan(
            plan_id="x86.local-unconditional-jump-copy",
            kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
            family=TargetLoweringFamily.X86_INLINE_ASM,
            priority_tier=PlanPriorityTier.X86_INLINE_ASM,
            deterministic_rank=34,
            required_features=frozenset({"x86:gpr_inline_asm"}),
            requirements=frozenset(requirements),
            metadata={
                "strategy": "x86_local_unconditional_jump_copy_inline_asm",
                "renderer_semantic_contract_id":
                    "x86.gnu-att.local-unconditional-jump.direct-copy.u32-u64.v2",
            },
            rationale=("A canonical direct local jump with one reachable bound "
                       "copy has a registered proof-bound x86 inline-asm route.",),
            reason_codes=("x86-local-unconditional-jump-copy-candidate",),
        )]
    requirements = {
        PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
        PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
        PlanRequirement.PRESERVE_CONTROL_FLOW,
    }

    if facts.has_asm_goto_semantics:
        requirements.add(PlanRequirement.PRESERVE_ASM_GOTO)

    from .asm_goto_region import PREDICATE_CONTRACTS
    asm_goto_semantic_contract_id = PREDICATE_CONTRACTS.get(facts.asm_goto_condition_kind)

    return [
        _plan(
            plan_id="structured.control-flow",
            kind=TargetLoweringKind.STRUCTURED_CONTROL_FLOW,
            family=TargetLoweringFamily.STRUCTURED_CFG,
            priority_tier=PlanPriorityTier.STRUCTURED_CFG,
            deterministic_rank=10,
            requirements=frozenset(requirements),
            metadata={
                "strategy": "structured_control_flow",
                "has_asm_goto": facts.has_asm_goto_semantics,
                "has_call": facts.has_call_semantics,
                "has_return": facts.has_return_semantics,
                "has_branch": facts.has_branch_semantics,
                "cfg_branch_condition_binding_id": (
                    None if facts.asm_goto_condition_operand_index is None
                    else f"asm-goto:{facts.asm_goto_condition_kind}:operand:{facts.asm_goto_condition_operand_index}"
                ),
                "renderer_semantic_contract_id": asm_goto_semantic_contract_id,
            },
            rationale=(
                "Control-flow-bearing semantics require a structured CFG "
                "lowering and cannot fall through to generic expression, "
                "memory, or register-only generators.",
            ),
            reason_codes=("control-flow-lowering-required",),
        ),
    ]


def _generate_atomic_candidates(
    facts: Phase6BCandidateFacts,
) -> list[TargetLoweringPlan]:
    candidates = [
        _plan(
            plan_id="c-builtin.atomic-load-n",
            kind=TargetLoweringKind.C_BUILTIN,
            family=TargetLoweringFamily.C_BUILTIN,
            priority_tier=PlanPriorityTier.C_BUILTIN,
            deterministic_rank=10,
            required_features=frozenset({"compiler:atomic-builtin"}),
            requirements=frozenset(
                {
                    PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                    PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                    PlanRequirement.PRESERVE_ATOMIC_ORDERING,
                    PlanRequirement.PRESERVE_MEMORY_ORDERING,
                    PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
                    PlanRequirement.PROVE_DEFINED_C_SEMANTICS,
                }
            ),
            metadata={
                "strategy": "compiler_atomic_builtin",
                "renderer_semantic_contract_id": "c.builtin.atomic-load-n.u32-u64.v2",
            },
            rationale=(
                "Atomic load is a candidate only for the registered "
                "__atomic_load_n typed-object and memory-order contract.",
            ),
            reason_codes=("atomic-load-builtin-candidate",),
        ),
        _plan(
            plan_id="c-builtin.atomic-store-n",
            kind=TargetLoweringKind.C_BUILTIN,
            family=TargetLoweringFamily.C_BUILTIN,
            priority_tier=PlanPriorityTier.C_BUILTIN,
            deterministic_rank=11,
            required_features=frozenset({"compiler:atomic-builtin"}),
            requirements=frozenset(
                {
                    PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                    PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                    PlanRequirement.PRESERVE_ATOMIC_ORDERING,
                    PlanRequirement.PRESERVE_MEMORY_ORDERING,
                    PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
                    PlanRequirement.PROVE_DEFINED_C_SEMANTICS,
                }
            ),
            metadata={
                "strategy": "compiler_atomic_builtin",
                "renderer_semantic_contract_id": "c.builtin.atomic-store-n.u32-u64.v2",
            },
            rationale=(
                "Atomic store is a candidate only for the registered "
                "__atomic_store_n typed-object and memory-order contract.",
            ),
            reason_codes=("atomic-store-builtin-candidate",),
        ),
    ]

    from .atomic_extrema import EXTREMA_RELATIONS
    for rank, operation in enumerate(
        ("fetch_add", "fetch_and", "fetch_or", "fetch_xor", "exchange", *EXTREMA_RELATIONS),
        start=12,
    ):
        candidates.append(_plan(
            plan_id=f"c-builtin.atomic-{operation.replace('_', '-')}",
            kind=TargetLoweringKind.C_BUILTIN,
            family=TargetLoweringFamily.C_BUILTIN,
            priority_tier=PlanPriorityTier.C_BUILTIN,
            deterministic_rank=rank,
            required_features=frozenset({"compiler:atomic-builtin"}),
            requirements=frozenset({
                PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                PlanRequirement.PRESERVE_ATOMIC_ORDERING,
                PlanRequirement.PRESERVE_MEMORY_ORDERING,
                PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
                PlanRequirement.PROVE_DEFINED_C_SEMANTICS,
            }),
            metadata={
                "strategy": "compiler_atomic_rmw_builtin",
                "atomic_operation_kind": operation,
                "supported_width_bits": (32, 64),
                "supported_orderings": (
                    "relaxed", "acquire", "release", "acq_rel", "seq_cst",
                ),
                "result_semantics": ("old_value", "none"),
                "required_target_feature": "compiler:atomic-builtin",
                "renderer_semantic_contract_id":
                    f"c.builtin.atomic-{operation.replace('_', '-')}.u32-u64.v2",
            },
            rationale=(
                "A typed atomic RMW may use only the public __atomic builtin "
                "whose operator, width, object, result and ordering contract match.",
            ),
            reason_codes=("atomic-rmw-builtin-candidate",),
        ))

    if facts.target_is_x86:
        # Every lock-based form has an independent semantic contract.  Phase
        # 6C rejects all except the one matching the authoritative RMW fact.
        lock_variants = (
            ("lock-xadd", "x86.gnu-att.atomic.lock-xadd.u32-u64.seq-cst.v1", 20),
            ("xchg", "x86.gnu-att.atomic.xchg.u32-u64.seq-cst.v1", 21),
        )
        for variant, semantic_contract_id, rank in lock_variants:
            candidates.append(
                _plan(
                    plan_id=f"x86.atomic.{variant}",
                    kind=TargetLoweringKind.X86_ATOMIC,
                    family=TargetLoweringFamily.X86_ATOMIC,
                    priority_tier=PlanPriorityTier.X86_ATOMIC_OR_BARRIER,
                    deterministic_rank=rank,
                    required_features=frozenset({"x86:atomic"}),
                    requirements=frozenset(
                        {
                            *_x86_requirements(
                                preserve_memory=True,
                                preserve_cc=True,
                            ),
                            PlanRequirement.PRESERVE_ATOMIC_ORDERING,
                            PlanRequirement.PRESERVE_MEMORY_ORDERING,
                        }
                    ),
                    metadata={
                        "strategy": "x86_lock_atomic",
                        "renderer_semantic_contract_id": semantic_contract_id,
                        "supported_width_bits": (32, 64),
                        "supported_orderings": ("seq_cst",),
                        "supported_address_spaces": ("riscv.default-data-address-space",),
                        "minimum_alignment_is_natural": True,
                        "result_semantics": "old_value",
                        "required_clobbers": ("memory", "cc"),
                        "required_target_feature": "x86:atomic",
                    },
                    rationale=(
                        "Lock-based x86 atomic candidate with a specific "
                        "operation, compiler-barrier and hardware-ordering "
                        "contract; it is not a generic memory-asm fallback.",
                    ),
                    reason_codes=("x86-lock-atomic-candidate", f"x86-atomic-{variant}"),
                )
            )

    return candidates


def _generate_barrier_candidates(
    facts: Phase6BCandidateFacts,
) -> list[TargetLoweringPlan]:
    candidates = [
        _plan(
            plan_id="c-builtin.barrier",
            kind=TargetLoweringKind.C_BUILTIN,
            family=TargetLoweringFamily.C_BUILTIN,
            priority_tier=PlanPriorityTier.C_BUILTIN,
            deterministic_rank=20,
            required_features=frozenset({"compiler:barrier-builtin"}),
            requirements=frozenset(
                {
                    PlanRequirement.PRESERVE_MEMORY_ORDERING,
                    PlanRequirement.PROVE_DEFINED_C_SEMANTICS,
                }
            ),
            metadata={
                "strategy": "compiler_barrier_builtin",
                "renderer_semantic_contract_id": "c.builtin.atomic-signal-fence.compiler-barrier.seq-cst.v1",
            },
            rationale=(
                "A compiler-only barrier is a candidate only for the "
                "registered __atomic_signal_fence contract; hardware "
                "barriers remain on their own fail-closed route.",
            ),
            reason_codes=("barrier-lowering-required",),
        )
    ]

    if facts.target_is_x86:
        from .fence_semantics import READ_FENCE_CONTRACT, READ_FENCE_DOMAIN, WB_FENCE_CONTRACT, WB_FENCE_DOMAIN

        routes = (
            ("read-order", READ_FENCE_CONTRACT, READ_FENCE_DOMAIN, 29),
            ("wb-order", WB_FENCE_CONTRACT, WB_FENCE_DOMAIN, 32),
            ("mfence", "x86.gnu-att.mfence.ordinary-rw.v2", "x86:hardware_fence", 30),
            ("serialize", "x86.gnu-att.serialize.instruction-serialization.v1", "x86:serialize", 31),
        )
        for route, semantic_id, feature, rank in routes:
            candidates.append(
                _plan(
                    plan_id=f"x86.barrier.{route}",
                    kind=TargetLoweringKind.X86_BARRIER,
                    family=TargetLoweringFamily.X86_BARRIER,
                    priority_tier=PlanPriorityTier.X86_ATOMIC_OR_BARRIER,
                    deterministic_rank=rank,
                    required_features=frozenset({feature}),
                    requirements=frozenset(
                        {
                            *_x86_requirements(preserve_memory=True),
                            PlanRequirement.PRESERVE_MEMORY_ORDERING,
                        }
                    ),
                    metadata={
                        "strategy": "x86_barrier",
                        "renderer_semantic_contract_id": semantic_id,
                    },
                    rationale=(
                        "x86 barrier candidate with a registered full-fence "
                        "or instruction-serialization contract; no generic "
                        "fence or instruction-stream fallback is permitted.",
                    ),
                    reason_codes=("x86-barrier-candidate", f"x86-barrier-{route}"),
                )
            )

    return candidates


def _memory_renderer_semantic_contract_id(
    source_model: SourceSemanticModel,
) -> str | None:
    """Return a registered direct scalar memory route, never a generic asm fallback."""
    from .source_model import SourceOperandAccess, SourceOperandKind, SourceOperationKind
    from .memory_access_semantics import value_matches
    width = source_model.memory.access_width_bits
    operands = tuple(source_model.operands.operands)
    address = [item for item in operands if item.kind in {SourceOperandKind.ADDRESS, SourceOperandKind.MEMORY}]
    if len(address) != 1 or address[0].address is None or not address[0].address.provenance_known:
        return None
    displacement = address[0].address.byte_offset
    if (not isinstance(displacement, int) or isinstance(displacement, bool) or
            not -(1 << 31) <= displacement < (1 << 31)):
        return None
    if any(item.early_clobber or item.tied_to_source_operand_index is not None for item in operands):
        return None
    if source_model.operation.kind is SourceOperationKind.LOAD:
        values = [item for item in operands if item is not address[0] and item.access is SourceOperandAccess.OUTPUT]
        if len(operands) == 2 and len(values) == 1 and value_matches(source_model.memory, values[0], width, "load"):
            from .memory_contracts import load_id
            return load_id(width,values[0].width_bits,source_model.memory.value_projection,displacement)
    if source_model.operation.kind is SourceOperationKind.STORE:
        values = [item for item in operands if item is not address[0] and item.access is SourceOperandAccess.INPUT]
        if len(operands) == 2 and len(values) == 1 and width in {8, 16, 32, 64} and value_matches(source_model.memory, values[0], width, "store"):
            suffix = "gpr-address" if displacement == 0 else "gpr-address-disp32"
            return f"x86.gnu-att.memory.store.{suffix}.u{width}.v1"
    return None


def _generate_memory_candidates(
    facts: Phase6BCandidateFacts,
    source_model: SourceSemanticModel,
) -> list[TargetLoweringPlan]:
    candidates: list[TargetLoweringPlan] = []

    if facts.c_structured_eligible and facts.c_semantics_are_defined:
        candidates.append(
            _plan(
                plan_id="c-structured.memory",
                kind=TargetLoweringKind.C_STRUCTURED,
                family=TargetLoweringFamily.PURE_C,
                priority_tier=PlanPriorityTier.PURE_C,
                deterministic_rank=20,
                requirements=frozenset(
                    {
                        PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                        PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                        PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
                        PlanRequirement.PROVE_DEFINED_C_SEMANTICS,
                    }
                ),
                metadata={
                    "strategy": "structured_c_memory",
                },
                rationale=(
                    "Non-atomic memory semantics may use structured C only "
                    "when SourceSemanticModel has established defined C "
                    "semantics.",
                ),
                reason_codes=("structured-memory-candidate",),
            )
        )

    if facts.target_is_x86:
        semantic_contract_id = _memory_renderer_semantic_contract_id(source_model)
        if semantic_contract_id is None:
            return candidates or [_unsupported_candidate(
                reason_code="memory-no-registered-direct-contract",
                rationale="Memory access lacks the complete direct address/value contract required by a registered x86 GNU asm recipe.",
            )]
        candidates.append(
            _plan(
                plan_id="x86.memory-inline-asm",
                kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
                family=TargetLoweringFamily.X86_INLINE_ASM,
                priority_tier=PlanPriorityTier.X86_INLINE_ASM,
                deterministic_rank=30,
                required_features=frozenset({"target:x86"}),
                requirements=_x86_requirements(
                    preserve_memory=True,
                    preserve_cc=True,
                ),
                metadata={
                    "strategy": "x86_memory_inline_asm",
                    "renderer_semantic_contract_id": semantic_contract_id,
                },
                rationale=(
                    "Memory semantics require Phase 6C derivation of memory "
                    "effects and Phase 6D proof of observable behavior.",
                ),
                reason_codes=("memory-inline-asm-candidate",),
            )
        )

    if not candidates:
        candidates.append(
            _unsupported_candidate(
                reason_code="memory-no-safe-family",
                rationale=(
                    "Memory semantics exist, but neither structured C nor a "
                    "supported target-specific candidate family is available."
                ),
            )
        )

    return candidates


def _generate_register_only_candidates(
    facts: Phase6BCandidateFacts,
    source_model: SourceSemanticModel,
) -> list[TargetLoweringPlan]:
    candidates: list[TargetLoweringPlan] = []

    # C_EXPRESSION 只能在所有普通路径条件均已满足时产生。
    if (
        facts.is_shell_neutral
        and facts.c_expression_eligible
        and facts.c_semantics_are_defined
    ):
        candidates.append(
            _plan(
                plan_id="c-expression.register-only",
                kind=TargetLoweringKind.C_EXPRESSION,
                family=TargetLoweringFamily.PURE_C,
                priority_tier=PlanPriorityTier.PURE_C,
                deterministic_rank=10,
                requirements=frozenset(
                    {
                        PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                        PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                        PlanRequirement.PROVE_SOURCE_TARGET_WIDTH_COMPATIBILITY,
                        PlanRequirement.PROVE_DEFINED_C_SEMANTICS,
                    }
                ),
                metadata={
                    "strategy": "pure_c_expression",
                    "shell_neutral": True,
                },
                rationale=(
                    "Pure C expression is considered only for shell-neutral, "
                    "register-only, defined-C semantics.",
                ),
                reason_codes=("pure-c-expression-candidate",),
            )
        )

    if facts.target_is_x86:
        value = source_model.value_operation
        from .wide_integer_target import CONTRACT_BY_OPERATION
        if value is not None and value.kind.value in CONTRACT_BY_OPERATION:
            operation = value.kind.value
            candidates.append(_plan(plan_id=f"x86.register-only-inline-asm.{operation.replace('_', '-')}",
                kind=TargetLoweringKind.X86_GNU_INLINE_ASM,family=TargetLoweringFamily.X86_INLINE_ASM,
                priority_tier=PlanPriorityTier.X86_INLINE_ASM,deterministic_rank=36,
                required_features=frozenset({"x86:gpr_inline_asm"}),
                requirements=_x86_requirements(preserve_cc=True),
                metadata={"renderer_semantic_contract_id":CONTRACT_BY_OPERATION[operation],
                          "semantic_input_indexes":value.input_operand_indexes},
                rationale=("Closed integer result with explicit scratch-register clobbers.",),
                reason_codes=(f"{operation.replace('_', '-')}-candidate",)))
            return candidates
        if (value is not None and value.complete and
                value.kind.value in {"signed_less", "unsigned_less", "signed_less_equal",
                                    "unsigned_less_equal", "equal", "not_equal"}):
            candidates.append(_plan(
                plan_id="x86.register-only-inline-asm.out-gpr-boolean-compare",
                kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
                family=TargetLoweringFamily.X86_INLINE_ASM,
                priority_tier=PlanPriorityTier.X86_INLINE_ASM,
                deterministic_rank=37,
                required_features=frozenset({"x86:gpr_inline_asm"}),
                requirements=_x86_requirements(preserve_cc=True),
                metadata={
                    "strategy": "x86_register_boolean_compare_inline_asm",
                    "renderer_semantic_contract_id":
                        "x86.gnu-att.gpr.out-gpr-boolean-compare.u32-u64.v1",
                },
                rationale=("Registered canonical integer comparison with an "
                           "explicit XLEN boolean result contract.",),
                reason_codes=("x86-boolean-compare-candidate",),
            ))
            return candidates
        if (value is not None and value.complete and value.immediate_value is None and
                value.kind.value in {"shift_left_register", "shift_right_logical_register", "shift_right_arithmetic_register"}):
            candidates.append(_plan(
                plan_id="x86.register-only-inline-asm.out-gpr-variable-shift",
                kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
                family=TargetLoweringFamily.X86_INLINE_ASM,
                priority_tier=PlanPriorityTier.X86_INLINE_ASM,
                deterministic_rank=37,
                required_features=frozenset({"x86:gpr_inline_asm"}),
                requirements=_x86_requirements(preserve_cc=True),
                metadata={
                    "strategy": "x86_register_variable_shift_inline_asm",
                    "renderer_semantic_contract_id":
                        "x86.gnu-att.gpr.out-gpr-variable-shift.u32-u64.v1",
                },
                rationale=("Registered variable-count shift: the count is "
                           "explicitly constrained to x86 CL and all width "
                           "and shell facts must be proven.",),
                reason_codes=("x86-variable-shift-candidate",),
            ))
            return candidates
        program = source_model.value_program
        if program is not None and program.complete:
            candidates.append(_plan(
                plan_id="x86.register-straight-line-program",
                kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
                family=TargetLoweringFamily.X86_INLINE_ASM,
                priority_tier=PlanPriorityTier.X86_INLINE_ASM,
                deterministic_rank=36,
                required_features=frozenset({"x86:gpr_inline_asm"}),
                requirements=_x86_requirements(preserve_cc=True),
                metadata={
                    "strategy": "x86_register_straight_line_program",
                    "renderer_semantic_contract_id":
                        "x86.gnu-att.gpr.straight-line-u32-u64.v1",
                    "program_instruction_count": len(program.instructions),
                    "program_width_bits": program.width_bits,
                },
                rationale=("Canonical straight-line GPR program with all "
                           "temporaries bound to observable outputs; constraints "
                           "and proof remain mandatory.",),
                reason_codes=("x86-register-straight-line-program-candidate",),
            ))
            return candidates
        sequence = source_model.value_operation
        if (sequence is not None and sequence.complete and
                sequence.kind.value == "add_then_shift_left_immediate"):
            # A two-result, early-clobber sequence needs its own registered
            # semantic contract.  It must never be mistaken for one of the
            # binary one-output variants below.
            candidates.append(_plan(
                plan_id="x86.register-sequence.add-then-shl-immediate",
                kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
                family=TargetLoweringFamily.X86_INLINE_ASM,
                priority_tier=PlanPriorityTier.X86_INLINE_ASM,
                deterministic_rank=37,
                required_features=frozenset({"x86:gpr_inline_asm"}),
                requirements=_x86_requirements(preserve_cc=True),
                metadata={
                    "strategy": "x86_register_sequence_inline_asm",
                    "renderer_semantic_contract_id":
                        "x86.gnu-att.gpr.add-then-shl-imm.u32-u64.early-clobber.v1",
                    "source_shift_amount": sequence.immediate_value,
                    "temporary_operand_index": sequence.temporary_operand_index,
                },
                rationale=("Registered two-output add-then-shift sequence; "
                           "6C/6D must prove every binding and early-clobber lifetime.",),
                reason_codes=("x86-register-sequence-candidate",),
            ))
            return candidates
        if (value is not None and value.complete and value.immediate_value is not None and
                value.kind.value in {"shift_left_immediate", "shift_right_logical_immediate",
                                     "shift_right_arithmetic_immediate"}):
            candidates.append(_plan(
                plan_id="x86.register-only-inline-asm.out-gpr-immediate-shift",
                kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
                family=TargetLoweringFamily.X86_INLINE_ASM,
                priority_tier=PlanPriorityTier.X86_INLINE_ASM,
                deterministic_rank=38,
                required_features=frozenset({"x86:gpr_inline_asm"}),
                requirements=_x86_requirements(preserve_cc=True),
                metadata={
                    "strategy": "x86_register_immediate_shift_inline_asm",
                    "renderer_semantic_contract_id":
                        "x86.gnu-att.gpr.out-gpr-immediate-shift.u32-u64.v1",
                    "source_shift_amount": value.immediate_value,
                },
                rationale=("Registered immediate-count shift with a typed operation, "
                           "width and count-range contract.",),
                reason_codes=("x86-immediate-shift-candidate",),
            ))
            return candidates
        # These are deliberately separate candidates.  Phase 6C validates the
        # exact operand-contract precondition selected here; Phase 6F must
        # never select a recipe from the incidental shape of an operand.
        #
        # The current catalogue intentionally covers only 32/64-bit binary
        # read-write GPR operations.  Input-only, write-only, tied-only,
        # fixed-register and 8/16-bit forms require source/target contracts
        # that are not yet modeled completely, so no candidate is generated
        # for them (fail closed).
        immediate_value = (
            None if source_model.value_operation is None
            else source_model.value_operation.immediate_value
        )
        operand_variants = (
            (
                "out-gpr-immediate",
                "x86.gnu-att.gpr.out-gpr-immediate-binary.v1",
                38,
                "early-clobber write-only output, register input, and proven immediate",
            ),
            (
                "out-gpr-gpr",
                "x86.gnu-att.gpr.out-gpr-gpr-binary.v1",
                39,
                "early-clobber write-only output and two register inputs",
            ),
            (
                "rw-gpr",
                "x86.gnu-att.gpr.rw-gpr-binary.v1",
                40,
                "general-register read-write output and register input",
            ),
            (
                "rw-immediate",
                "x86.gnu-att.gpr.rw-immediate-binary.v1",
                41,
                "general-register read-write output and immediate input",
            ),
            (
                "rw-early-clobber",
                "x86.gnu-att.gpr.rw-early-clobber-binary.v1",
                42,
                "early-clobber general-register read-write output",
            ),
        )
        for variant, semantic_contract_id, rank, description in operand_variants:
            # An immediate is a structured canonical p-code fact, not a GNU
            # source operand.  Only the dedicated output/register/immediate
            # route may consume it; all other operand contracts retain their
            # existing exact shapes.
            if variant == "out-gpr-immediate" and immediate_value is None:
                continue
            if variant not in {"out-gpr-immediate", "rw-immediate"} and immediate_value is not None:
                continue
            candidates.append(
                _plan(
                    plan_id=f"x86.register-only-inline-asm.{variant}",
                    kind=TargetLoweringKind.X86_GNU_INLINE_ASM,
                    family=TargetLoweringFamily.X86_INLINE_ASM,
                    priority_tier=PlanPriorityTier.X86_INLINE_ASM,
                    deterministic_rank=rank,
                    required_features=frozenset({"x86:gpr_inline_asm"}),
                    requirements=_x86_requirements(preserve_cc=True),
                    metadata={
                        "strategy": "x86_register_only_inline_asm",
                        "operand_contract_variant": variant,
                        "renderer_semantic_contract_id": semantic_contract_id,
                        "source_immediate_value": immediate_value,
                    },
                    rationale=(
                        "Register-only x86 inline asm candidate with an "
                        f"explicit {description} contract; constraints and "
                        "semantic equivalence must still be proven.",
                    ),
                    reason_codes=(
                        "x86-register-only-candidate",
                        f"x86-operand-contract-{variant}",
                    ),
                )
            )

    if not candidates:
        candidates.append(
            _unsupported_candidate(
                reason_code="register-only-no-safe-family",
                rationale=(
                    "No pure-C eligibility and no supported target-specific "
                    "register-only lowering family are available."
                ),
            )
        )

    return candidates


def _stable_sort_and_freeze(
    candidates: list[TargetLoweringPlan],
) -> tuple[TargetLoweringPlan, ...]:
    """
    按 plan_id 去重，并使用 TargetLoweringPlan.sort_key 做稳定排序。

    同一 plan_id 若对应不同 plan content，说明 generator 内部产生了不一致
    candidate；这必须是实现错误，而不是静默地选择其中一个。
    """
    by_plan_id: dict[str, TargetLoweringPlan] = {}

    for candidate in candidates:
        previous = by_plan_id.get(candidate.plan_id)

        if previous is None:
            by_plan_id[candidate.plan_id] = candidate
            continue

        if previous != candidate:
            raise ValueError(
                "Conflicting Phase 6B candidates share plan_id "
                f"{candidate.plan_id!r}"
            )

    return tuple(
        sorted(
            by_plan_id.values(),
            key=lambda candidate: candidate.sort_key,
        )
    )


def generate_candidate_plans(
    source_model: SourceSemanticModel,
    *,
    privileged_functional_policy=None,
) -> tuple[TargetLoweringPlan, ...]:
    """
    生成 Phase 6B candidate target-lowering plans。

    本函数的输出只是候选集，不是最终 lowering selection：

      Phase 6B:
          generate_candidate_plans()

      Phase 6C:
          derive target constraints for each candidate

      Phase 6D:
          prove source semantics == target lowering semantics

      Phase 6E:
          sort/select only approved candidates

    高风险路径采用优先分派和早返回，保证 generic generator 不会把不安全的
    C_EXPRESSION 或 register-only candidate 重新加入候选集。
    """
    if getattr(source_model, "lrsc_sequence", None) is not None:
        from .lrsc_target import candidate
        return candidate(source_model)
    facts = _facts_from(source_model)

    # Privileged architectural state is an exclusive family.  It may never
    # compete with generic HELPER_CALL, register-only, or pure-C lowering.
    privileged = getattr(source_model, "privileged_state", None)
    # The ordinary CLI path deliberately supplies a typed ``present=False``
    # privileged observation.  Absence must not claim the exclusive
    # privileged candidate family and suppress normal add/shift/load plans.
    if (
        privileged is not None
        and privileged.state is not None
        and privileged.state.present
    ):
        semantic_classes = frozenset(privileged.semantic_classes)
        if (
            not privileged.classification_complete
            or PrivilegedSemanticClass.UNKNOWN in semantic_classes
        ):
            return ()
        if PrivilegedSemanticClass.FPU_ARCHITECTURAL_STATE in semantic_classes:
            return _stable_sort_and_freeze([_unsupported_candidate(
                reason_code="privileged-needs-route-fpu-state",
                rationale=("FPU CSR state requires the independent FPU "
                           "architectural-state route.",),
            )])
        if privileged.requires_whole_function_lowering:
            return _stable_sort_and_freeze([_plan(
                plan_id="privileged-state-machine.needs-route.v1",
                kind=TargetLoweringKind.PRIVILEGED_STATE_MACHINE,
                family=TargetLoweringFamily.PRIVILEGED_STATE_MACHINE,
                priority_tier=PlanPriorityTier.PRIVILEGED_STATE_MACHINE,
                deterministic_rank=10,
                requirements=frozenset({
                    PlanRequirement.PROVE_PRIVILEGED_STATE_COMPLETE,
                    PlanRequirement.PRESERVE_PRIVILEGED_CONTROL_FLOW,
                    PlanRequirement.PROVE_NO_GENERIC_HELPER_FALLBACK,
                }),
                metadata={
                    "strategy": "whole_function_privileged_state_machine",
                    "local_fragment_replacement_forbidden": True,
                    "privileged_semantic_classes": tuple(sorted(
                        item.value for item in semantic_classes
                    )),
                },
                rationale=("Privilege return/function-boundary state requires "
                           "whole-function or machine-state lowering.",),
                reason_codes=("privileged-state-machine-needs-route",),
            )])
        if (
            not privileged.complete
            or not privileged.strict_translation_eligible
            or privileged.state is None
            or not privileged.state.present
            or not facts.model_is_consistent
            or facts.has_opaque_semantics
            or facts.has_unmodelled_semantics
            or not facts.shell_semantics_are_known
            or not source_model.operands.complete
            or any(item.width_bits is None
                   for item in source_model.operands.operands)
        ):
            return ()
        requirements = {
            PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
            PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
            PlanRequirement.PROVE_EXACT_PRIVILEGED_RUNTIME_CONTRACT,
            PlanRequirement.PROVE_PRIVILEGED_STATE_COMPLETE,
            PlanRequirement.PROVE_PRIVILEGED_EFFECT_COVERAGE,
            PlanRequirement.PROVE_TARGET_EXECUTION_PROFILE,
            PlanRequirement.PRESERVE_PRIVILEGED_TRAPS,
            PlanRequirement.PRESERVE_PRIVILEGED_CONTROL_FLOW,
            PlanRequirement.PRESERVE_PRIVILEGED_MEMORY_EFFECTS,
            PlanRequirement.PRESERVE_PRIVILEGED_SHELL,
            PlanRequirement.PROVE_NO_GENERIC_HELPER_FALLBACK,
            PlanRequirement.PRESERVE_VOLATILE,
            PlanRequirement.PRESERVE_MEMORY_CLOBBER,
            PlanRequirement.PRESERVE_CC_CLOBBER,
        }
        if source_model.microarch.explicitly_microarch_sensitive:
            requirements.add(PlanRequirement.PRESERVE_MICROARCH_INTENT)
        if semantic_classes == frozenset({
            PrivilegedSemanticClass.COUNTER_OBSERVATION
        }):
            strict_plan_id = "counter-observation.strict-adapter.v1"
            strict_kind = TargetLoweringKind.COUNTER_OBSERVATION_ADAPTER
            strict_family = TargetLoweringFamily.COUNTER_OBSERVATION
            strict_priority = PlanPriorityTier.COUNTER_OBSERVATION
            strict_strategy = "counter_observation_exact_adapter"
        elif semantic_classes and semantic_classes <= frozenset({
            PrivilegedSemanticClass.ADDRESS_TRANSLATION_STATE,
            PrivilegedSemanticClass.TLB_MAINTENANCE,
        }):
            strict_plan_id = "privileged-runtime.mmu-tlb.v1"
            strict_kind = TargetLoweringKind.MMU_RUNTIME_ADAPTER
            strict_family = TargetLoweringFamily.PRIVILEGED_MMU
            strict_priority = PlanPriorityTier.PRIVILEGED_MMU
            strict_strategy = "exact_mmu_tlb_runtime"
        elif semantic_classes == frozenset({
            PrivilegedSemanticClass.TRAP_SERVICE
        }):
            environment_route = privileged_environment_route_kind(privileged)
            strict_plan_id = (
                "privileged-runtime.ecall-environment.v1"
                if environment_route is PrivilegedEnvironmentRouteKind.ECALL
                else "privileged-runtime.trap-service.v1"
            )
            strict_kind = TargetLoweringKind.SYSCALL_OR_SERVICE_ABI_ADAPTER
            strict_family = TargetLoweringFamily.PRIVILEGED_SERVICE_ABI
            strict_priority = PlanPriorityTier.PRIVILEGED_SERVICE_ABI
            strict_strategy = (
                "exact_ecall_environment_service_abi"
                if environment_route is PrivilegedEnvironmentRouteKind.ECALL
                else "exact_trap_service_abi"
            )
        elif semantic_classes == frozenset({
            PrivilegedSemanticClass.INTERRUPT_EVENT
        }):
            environment_route = privileged_environment_route_kind(privileged)
            strict_plan_id = (
                "privileged-runtime.wfi-environment.v1"
                if environment_route is PrivilegedEnvironmentRouteKind.WFI
                else "privileged-runtime.interrupt-event.v1"
            )
            strict_kind = TargetLoweringKind.PRIVILEGED_EVENT_ADAPTER
            strict_family = TargetLoweringFamily.PRIVILEGED_EVENT
            strict_priority = PlanPriorityTier.PRIVILEGED_EVENT
            strict_strategy = (
                "exact_wfi_wait_wakeup_runtime"
                if environment_route is PrivilegedEnvironmentRouteKind.WFI
                else "exact_interrupt_event_runtime"
            )
        else:
            strict_plan_id = (
                "privileged-runtime.csr-state.v1"
                if semantic_classes == frozenset({
                    PrivilegedSemanticClass.PRIVILEGED_CSR_STATE
                })
                else "privileged-runtime.compound-state.v1"
            )
            strict_kind = TargetLoweringKind.PRIVILEGED_RUNTIME_ADAPTER
            strict_family = TargetLoweringFamily.PRIVILEGED_RUNTIME
            strict_priority = PlanPriorityTier.PRIVILEGED_RUNTIME
            strict_strategy = (
                "exact_privileged_csr_runtime"
                if semantic_classes == frozenset({
                    PrivilegedSemanticClass.PRIVILEGED_CSR_STATE
                })
                else "exact_compound_privileged_runtime"
            )

        candidates = [_plan(
            plan_id=strict_plan_id,
            kind=strict_kind,
            family=strict_family,
            priority_tier=strict_priority,
            deterministic_rank=10,
            required_features=frozenset({"target:x86"}),
            requirements=frozenset(requirements),
            metadata={
                "strategy": strict_strategy,
                "exact_registry_lookup_required": True,
                "source_symbol_or_service_number_inference_forbidden": True,
                "direct_host_privileged_instruction_forbidden": True,
                "privileged_semantic_classes": tuple(sorted(
                    item.value for item in semantic_classes
                )),
                "environment_route_kind": (
                    privileged_environment_route_kind(privileged).value
                ),
                "explicit_environment_contract_required": (
                    privileged_environment_route_kind(privileged)
                    is not PrivilegedEnvironmentRouteKind.GENERIC
                ),
            },
            rationale=("Complete privileged effects require one exact, "
                       "versioned target runtime contract.",),
            reason_codes=("privileged-runtime-contract-required",),
        )]
        # The explicit policy merely permits consideration.  Phase 6C still
        # requires an exact source/observability/target registry match and
        # Phase 6D proves every functional observable.  Incomplete/unknown
        # privileged state returned above and can never reach this branch.
        functional_counter = semantic_classes == frozenset({
            PrivilegedSemanticClass.COUNTER_OBSERVATION
        })
        functional_wfi = (
            semantic_classes == frozenset({PrivilegedSemanticClass.INTERRUPT_EVENT})
            and privileged_environment_route_kind(privileged)
            is PrivilegedEnvironmentRouteKind.WFI
        )
        if (
            (functional_counter or functional_wfi)
            and bool(getattr(
                privileged_functional_policy, "enabled", False
            ))
            and privileged.functional_fallback_eligible
        ):
            candidates.append(_plan(
                plan_id=(
                    "counter-observation.functional-contract.v1"
                    if functional_counter else "wfi-wait-intent.functional-contract.v1"
                ),
                kind=TargetLoweringKind.PRIVILEGED_FUNCTIONAL_FALLBACK,
                family=TargetLoweringFamily.PRIVILEGED_FUNCTIONAL,
                priority_tier=PlanPriorityTier.PRIVILEGED_FUNCTIONAL,
                deterministic_rank=10,
                required_features=frozenset({"target:x86"}),
                requirements=frozenset({
                    PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                    PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                    PlanRequirement.PROVE_FUNCTIONAL_FALLBACK_POLICY_ENABLED,
                    PlanRequirement.PROVE_FUNCTIONAL_OBSERVABILITY_COMPLETE,
                    PlanRequirement.PROVE_EXACT_PRIVILEGED_FUNCTIONAL_CONTRACT,
                    PlanRequirement.PRESERVE_FUNCTIONAL_OUTPUTS,
                    PlanRequirement.PRESERVE_FUNCTIONAL_MEMORY,
                    PlanRequirement.PRESERVE_FUNCTIONAL_ERROR,
                    PlanRequirement.PRESERVE_FUNCTIONAL_TERMINATION,
                    PlanRequirement.PRESERVE_FUNCTIONAL_TRAPS,
                    PlanRequirement.PROVE_IGNORED_PRIVILEGED_STATE_AUTHORITY,
                    PlanRequirement.PROVE_NO_UNKNOWN_PRIVILEGED_STATE,
                    PlanRequirement.PRESERVE_PRIVILEGED_SHELL,
                    PlanRequirement.PROVE_NO_GENERIC_HELPER_FALLBACK,
                    PlanRequirement.PRESERVE_VOLATILE,
                    PlanRequirement.PRESERVE_MEMORY_CLOBBER,
                    PlanRequirement.PRESERVE_CC_CLOBBER,
                }),
                metadata={
                    "strategy": (
                        "counter_observation_functional_fallback"
                        if functional_counter else "wfi_wait_intent_functional_fallback"
                    ),
                    "privileged_semantic_classes": tuple(sorted(
                        item.value for item in semantic_classes
                    )),
                    "preserved_environment_semantics": (
                        () if functional_counter else ("waiting_intent",)
                    ),
                    "not_preserved_environment_semantics": (
                        () if functional_counter else (
                            "architectural_interrupt_wakeup",
                            "architectural_state_transition",
                        )
                    ),
                },
                rationale=("Explicit policy permits a registered functional-only "
                           "fallback without claiming architecture equivalence.",),
                reason_codes=("privileged-functional-contract-required",),
            ))
        return _stable_sort_and_freeze(candidates)

    # 1. 验证 SourceSemanticModel 依赖状态一致性；
    # 2. 全局 fail-closed gate。
    if _has_global_fail_closed_state(facts):
        return ()

    # Shell-aware fragments may still have a registered x86 GNU-asm route.
    # Phase 6B does not approve that route: 6C derives the exact volatile /
    # operand / clobber contract and 6D proves it.  Pure C remains restricted
    # to shell-neutral candidates in _generate_register_only_candidates().

    # ret/jr ra, call frames, and ABI-visible save/restore operations change
    # the containing C function's contract.  They are not safe fragment-local
    # helper calls and must be handled by a future whole-function route.
    if facts.requires_whole_function_abi_lowering:
        return _stable_sort_and_freeze([_unsupported_candidate(
            reason_code="whole-function-abi-lowering-required",
            rationale=(
                "Source stack-frame semantics cross a function ABI boundary; "
                "fragment-local lowering is forbidden; dispatch to the "
                "independent whole-function translation mode."
            ),
        )])

    # A source local ABI call is never a generic helper call.  It can only be
    # lowered through the independently modelled exact-wrapper route.
    if facts.has_exact_abi_wrapper_eligibility:
        return _stable_sort_and_freeze([_plan(
            plan_id="abi-wrapper.scalar-direct-call.v1",
            kind=TargetLoweringKind.ABI_WRAPPER_CALL,
            family=TargetLoweringFamily.ABI_WRAPPER,
            priority_tier=PlanPriorityTier.ABI_WRAPPER,
            deterministic_rank=10,
            requirements=frozenset({
                PlanRequirement.AUTHORITATIVE_OPERAND_BINDINGS,
                PlanRequirement.AUTHORITATIVE_OPERAND_WIDTHS,
                PlanRequirement.PROVE_EXACT_ABI_WRAPPER_CONTRACT,
                PlanRequirement.PROVE_DIRECT_CALLEE_IDENTITY,
                PlanRequirement.PROVE_ARGUMENT_LOCATION_MAPPING,
                PlanRequirement.PROVE_RETURN_LOCATION_MAPPING,
                PlanRequirement.PROVE_CALLER_SAVED_EFFECTS,
                PlanRequirement.PROVE_CALLEE_SAVED_PRESERVATION,
                PlanRequirement.PROVE_CALL_STACK_ALIGNMENT,
                PlanRequirement.PROVE_CALL_MEMORY_EFFECTS,
                PlanRequirement.PROVE_NO_UNWIND_OR_NONLOCAL_TRANSFER,
                PlanRequirement.PROVE_PIC_PLT_TLS_COMPATIBILITY,
                PlanRequirement.PROVE_NO_OBSERVABLE_RA_STATE,
                PlanRequirement.PROVE_DEFINED_C_SEMANTICS,
            }),
            metadata={"strategy":"exact_abi_wrapper_call", "renderer_semantic_contract_id":"abi-wrapper.scalar-direct-call.v1"},
        )])

    # An explicit source helper contract has priority over family heuristics.
    # No helper candidate is emitted for an unknown symbol or absent contract.
    if facts.has_required_helper_semantics:
        return _stable_sort_and_freeze(_generate_registered_helper_candidates(facts))

    # 3. microarch-sensitive / unknown-microarch。
    if facts.requires_microarch_specialization:
        return _stable_sort_and_freeze(
            _generate_microarch_candidates(facts)
        )

    # 4. stack/frame-sensitive。
    if facts.is_stack_or_frame_sensitive:
        if facts.has_virtual_private_frame_eligibility:
            return _stable_sort_and_freeze(_generate_virtual_private_frame_candidates(facts))
        if facts.has_stack_address_rebinding_eligibility:
            return _stable_sort_and_freeze(_generate_stack_address_rebinding_candidates(facts))
        return _stable_sort_and_freeze(
            _generate_abi_aware_candidates(facts)
        )

    # 5. CFG / asm-goto / call / return / branch。
    if facts.requires_control_flow_lowering:
        return _stable_sort_and_freeze(
            _generate_cfg_candidates(facts)
        )

    # 6. atomic / barrier。
    #
    # atomic 优先于 barrier：atomic semantics 通常携带比普通 barrier 更强的
    # ordering 与 read-modify-write proof obligation。
    if facts.has_atomic_semantics:
        return _stable_sort_and_freeze(
            _generate_atomic_candidates(facts)
        )

    if facts.has_barrier_semantics:
        return _stable_sort_and_freeze(
            _generate_barrier_candidates(facts)
        )

    # 7. 普通 non-atomic memory read/write。
    if facts.has_non_atomic_memory_semantics:
        return _stable_sort_and_freeze(
            _generate_memory_candidates(facts, source_model)
        )

    # 8/9/10. shell-neutral register-only normal path。
    return _stable_sort_and_freeze(
        _generate_register_only_candidates(facts, source_model)
    )
