"""Phase 6F: fail-closed rendering of an already approved lowering contract.

This module deliberately consumes no raw asm, lift, CFG, or renderer output
from earlier stages.  It serializes only an ``ApprovedTargetLoweringPlan`` and
an explicit renderer contract registered for that exact plan id.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Mapping

from .phase6c_constraints import (
    TargetAsmDialect, TargetConstraintModel, TargetOperandClass,
    TargetOperandConstraint, TargetOperandRole, TargetEnvironment,
)
from .phase6d_common import SemanticProofResult, constraint_identity
from .phase6e_selection import ApprovedTargetLoweringPlan
from .phase6e_selection import FinalSelectionKind, FinalSelectionResult
from .plan_types import TargetLoweringKind
from .target_register_policy import (
    audit_translator_emitted_target_registers,
    is_forbidden_host_stack_frame_register,
)
from .privileged_emitted_audit import audit_privileged_emitted_text
from .privileged_renderer_manifest import PrivilegedRecipeKind


class RendererContractKind(str, Enum):
    C_EXPRESSION = "c_expression"
    C_BUILTIN = "c_builtin"
    GNU_INLINE_ASM = "gnu_inline_asm"
    GNU_ASM_GOTO = "gnu_asm_goto"
    HELPER_CALL = "helper_call"
    STRUCTURED_CONTROL_FLOW = "structured_control_flow"
    STACK_ADDRESS_REBINDING = "stack_address_rebinding"
    VIRTUAL_PRIVATE_FRAME = "virtual_private_frame"
    ABI_WRAPPER_CALL = "abi_wrapper_call"
    PRIVILEGED_RUNTIME = "privileged_runtime"
    KEEP_ANNOTATION = "keep_annotation"
    UNSUPPORTED_DIAGNOSTIC = "unsupported_diagnostic"


_STRICT_PRIVILEGED_KINDS = frozenset({
    TargetLoweringKind.COUNTER_OBSERVATION_ADAPTER,
    TargetLoweringKind.SYSCALL_OR_SERVICE_ABI_ADAPTER,
    TargetLoweringKind.PRIVILEGED_EVENT_ADAPTER,
    TargetLoweringKind.MMU_RUNTIME_ADAPTER,
    TargetLoweringKind.PRIVILEGED_RUNTIME_ADAPTER,
})

class RenderedReplacementKind(str, Enum):
    C_EXPRESSION = "c_expression"
    C_BUILTIN = "c_builtin"
    GNU_INLINE_ASM = "gnu_inline_asm"
    GNU_ASM_GOTO = "gnu_asm_goto"
    HELPER_CALL = "helper_call"
    STRUCTURED_CONTROL_FLOW = "structured_control_flow"
    STACK_ADDRESS_REBINDING = "stack_address_rebinding"
    VIRTUAL_PRIVATE_FRAME = "virtual_private_frame"
    ABI_WRAPPER_CALL = "abi_wrapper_call"
    PRIVILEGED_RUNTIME_ADAPTER = "privileged_runtime_adapter"
    PRIVILEGED_FUNCTIONAL_FALLBACK = "privileged_functional_fallback"
    KEEP_ANNOTATION = "keep_annotation"
    UNSUPPORTED_DIAGNOSTIC = "unsupported_diagnostic"
    INTERNAL_ERROR = "internal_error"


class RenderReasonCode(str, Enum):
    INTERNAL_INVARIANT_FAILURE = "phase6f.internal_invariant_failure"
    APPROVED_PLAN_INCONSISTENT = "phase6f.approved_plan_inconsistent"
    CONSTRAINT_CONTRACT_INCONSISTENT = "phase6f.constraint_contract_inconsistent"
    RENDERER_CAPABILITY_UNAVAILABLE = "phase6f.renderer_capability_unavailable"
    RENDERER_CONTRACT_MISSING = "phase6f.renderer_contract_missing"
    OPERAND_BINDING_MISSING = "phase6f.operand_binding_missing"
    TIED_OUTPUT_MISSING = "phase6f.tied_output_missing"
    FIXED_REGISTER_UNENCODABLE = "phase6f.fixed_register_constraint_unencodable"
    HOST_STACK_FRAME_REGISTER_FORBIDDEN = "phase6f.host_stack_frame_register_forbidden"
    LABEL_BINDING_MISSING = "phase6f.label_binding_missing"
    HELPER_CONTRACT_MISSING = "phase6f.helper_contract_missing"
    PLAN_KIND_CONTRACT_MISMATCH = "phase6f.plan_kind_contract_mismatch"
    ASM_GOTO_LABEL_CONTRACT_MISMATCH = "phase6f.asm_goto_label_contract_mismatch"
    SELECTION_RESULT_INCONSISTENT = "phase6f.selection_result_inconsistent"
    PRIVILEGED_RECIPE_INCONSISTENT = "phase6f.privileged_recipe_inconsistent"
    PRIVILEGED_EMITTED_TEXT_FORBIDDEN = "phase6f.privileged_emitted_text_forbidden"


@dataclass(frozen=True)
class COperandRef:
    operand_index: int


@dataclass(frozen=True)
class CBinaryExpression:
    operator: str
    left: "CExpressionNode"
    right: "CExpressionNode"


@dataclass(frozen=True)
class CLiteralExpression:
    spelling: str


CExpressionNode = COperandRef | CBinaryExpression | CLiteralExpression


@dataclass(frozen=True)
class CExpressionRecipe:
    expression: CExpressionNode
    result_operand_index: int | None = None


@dataclass(frozen=True)
class CBuiltinArgument:
    """One explicitly typed renderer argument; never inferred at render time."""
    operand_index: int | None = None
    literal: str | None = None

    object_type_operand_index: int | None = None
    address_of_lvalue: bool = False
    object_type_is_lvalue: bool = False

    def __post_init__(self) -> None:
        if type(self.address_of_lvalue) is not bool or type(self.object_type_is_lvalue) is not bool:
            raise ValueError('builtin projection flags must be booleans')
        if self.address_of_lvalue and self.operand_index is None:
            raise ValueError('address projection requires an operand binding')
        if self.object_type_is_lvalue and self.object_type_operand_index is None:
            raise ValueError('object type projection requires an object binding')
        if (self.operand_index is None) == (self.literal is None):
            raise ValueError("C builtin argument requires exactly one source")
        if self.operand_index is not None and (
                isinstance(self.operand_index, bool) or
                not isinstance(self.operand_index, int) or self.operand_index < 0):
            raise TypeError("operand_index must be a non-negative int")
        if self.literal is not None and (not isinstance(self.literal, str) or not self.literal.strip()):
            raise TypeError("literal must be a non-empty str")

        if self.object_type_operand_index is not None and (self.operand_index is None
                or type(self.object_type_operand_index) is not int or self.object_type_operand_index<0):
            raise ValueError('builtin argument conversion lacks a typed object')


@dataclass(frozen=True)
class CBuiltinRecipe:
    builtin_identifier: str
    argument_operand_indexes: tuple[int, ...] = ()
    result_operand_index: int | None = None
    # New recipes must use argument_sequence.  The legacy field remains only
    # for existing callers while they migrate to a fully explicit contract.
    argument_sequence: tuple[CBuiltinArgument, ...] = ()
    required_declaration: str | None = None
    compiler_barrier_shell: bool = False
    result_projection: str = "identity"


@dataclass(frozen=True)
class GnuInlineAsmRecipe:
    template: str
    output_operand_indexes: tuple[int, ...]
    input_operand_indexes: tuple[int, ...]
    # A registered atomic recipe may explicitly turn a proven address binding
    # into the C lvalue used by a GNU "m" operand.  Renderer never guesses
    # this from the operand class or template.
    memory_dereference_operand_indexes: tuple[int, ...] = ()
    register_clobbers: tuple[str, ...] = ()


@dataclass(frozen=True)
class GnuAsmGotoRecipe(GnuInlineAsmRecipe):
    label_bindings: tuple["GnuAsmGotoLabelBinding", ...] = ()


@dataclass(frozen=True)
class GnuAsmGotoLabelBinding:
    label: str
    target_continuation_id: str


@dataclass(frozen=True)
class HelperCallRecipe:
    helper_symbol: str
    argument_operand_indexes: tuple[int, ...]
    result_operand_index: int | None = None
    runtime_contract_id: str = ""
    semantic_version: str = ""
    required_header: str = ""
    runtime_library: str = ""


@dataclass(frozen=True)
class StructuredControlFlowRecipe:
    statements: tuple["StructuredStatement", ...]
    label_bindings: tuple[GnuAsmGotoLabelBinding, ...] = ()


@dataclass(frozen=True)
class StructuredStatement:
    kind: str
    text: str

@dataclass(frozen=True)
class StackAddressRebindingRecipe:
    contract_id: str
    # memcpy is deliberately used instead of a cast/dereference: it avoids
    # inventing effective-type or alignment semantics in the renderer.
    use_memcpy: bool = True
    required_header: str = "string.h"

@dataclass(frozen=True)
class VirtualPrivateFrameRecipe:
    contract_id:str; frame_size_bytes:int; required_alignment_bytes:int
    storage_identifier:str="__rv2x86_frame"
    required_header:str="string.h"
    explicit_host_stack_pointer_mutation_forbidden:bool=True
    bound_scalar_storage: bool = False

@dataclass(frozen=True)
class AbiWrapperCallRecipe:
    contract_id:str; wrapper_symbol:str
    argument_operand_indexes:tuple[int,...]; return_operand_indexes:tuple[int,...]
    required_headers:tuple[str,...]=(); required_library:str|None=None


@dataclass(frozen=True)
class PrivilegedRuntimeRecipe:
    semantic_contract_id: str
    renderer_contract_id: str
    recipe_kind: PrivilegedRecipeKind
    callable_identifier: str
    argument_operand_indexes: tuple[int, ...]
    result_operand_indexes: tuple[int, ...]
    required_headers: tuple[str, ...]
    required_libraries: tuple[str, ...]
    manifest_id: str
    manifest_version: str
    source_registry_version: str


@dataclass(frozen=True)
class RendererContract:
    contract_id: str
    plan_id: str
    kind: RendererContractKind
    payload: object
    required_features: frozenset[str] = frozenset()


@dataclass(frozen=True)
class RendererContext:
    """Explicit C-expression/lvalue bindings and plan-id keyed recipes."""
    contracts_by_plan_id: Mapping[str, RendererContract]
    operand_bindings: Mapping[int, str]
    stack_object_bindings: Mapping[str, str] = field(default_factory=dict)  # verified lvalue/address expressions
    renderer_id: str = "phase6f.gnu-att"
    renderer_version: str = "1"
    source_fragment_id: str = ""


@dataclass(frozen=True)
class Phase6FRenderRequest:
    approved_plan: ApprovedTargetLoweringPlan
    target_environment: TargetEnvironment
    renderer_context: RendererContext


@dataclass(frozen=True)
class GnuAsmOperand:
    constraint: str
    expression: str


@dataclass(frozen=True)
class GnuAsmNode:
    template: str
    volatile: bool
    outputs: tuple[GnuAsmOperand, ...]
    inputs: tuple[GnuAsmOperand, ...]
    clobbers: tuple[str, ...]
    goto_labels: tuple[str, ...] = ()


@dataclass(frozen=True)
class RenderedReplacement:
    kind: RenderedReplacementKind
    target_ast: object | None
    emitted_text: str | None
    diagnostics: tuple[RenderReasonCode, ...]
    source_model_id: str
    approved_plan_id: str | None
    renderer_id: str
    renderer_version: str
    renderer_contract_id: str = ""
    required_headers: tuple[str, ...] = ()
    required_libraries: tuple[str, ...] = ()
    runtime_manifest_id: str = ""
    runtime_manifest_version: str = ""


def _environment_id(e: TargetEnvironment) -> str:
    return f"{e.architecture.value}:{e.abi.value}:{e.asm_dialect.value}"


def _failure(request: Phase6FRenderRequest, code: RenderReasonCode, *, internal: bool) -> RenderedReplacement:
    approved = request.approved_plan if isinstance(request.approved_plan, ApprovedTargetLoweringPlan) else None
    return RenderedReplacement(
        RenderedReplacementKind.INTERNAL_ERROR if internal else RenderedReplacementKind.UNSUPPORTED_DIAGNOSTIC,
        None, None, (code,), "" if approved is None else approved.source_model_id,
        None if approved is None else approved.plan.plan_id,
        request.renderer_context.renderer_id, request.renderer_context.renderer_version,
    )


def _validate(request: Phase6FRenderRequest) -> RenderReasonCode | None:
    if not isinstance(request.approved_plan, ApprovedTargetLoweringPlan):
        return RenderReasonCode.APPROVED_PLAN_INCONSISTENT
    a = request.approved_plan
    if not isinstance(a.constraints, TargetConstraintModel) or not isinstance(a.proof, SemanticProofResult):
        return RenderReasonCode.APPROVED_PLAN_INCONSISTENT
    if not a.proof.approved or a.proof.evidence is None or a.constraints.plan_id != a.plan.plan_id:
        return RenderReasonCode.APPROVED_PLAN_INCONSISTENT
    e = a.proof.evidence
    if (a.proof.plan_id != a.plan.plan_id or e.plan_id != a.plan.plan_id or
            e.constraints_plan_id != a.plan.plan_id or e.constraints_id != constraint_identity(a.constraints) or
            a.target_environment_id != _environment_id(request.target_environment) or
            e.target_environment_id != a.target_environment_id or a.constraints.environment != request.target_environment):
        return RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT
    if not a.plan.supports_features(request.target_environment.available_features):
        return RenderReasonCode.RENDERER_CAPABILITY_UNAVAILABLE
    return None


def _binding(context: RendererContext, index: int) -> str | None:
    value = context.operand_bindings.get(index)
    return value if isinstance(value, str) and value.strip() else None


def _render_c_expression(node: CExpressionNode, context: RendererContext) -> str | None:
    if isinstance(node, COperandRef):
        return _binding(context, node.operand_index)
    if isinstance(node, CLiteralExpression):
        return node.spelling if node.spelling.strip() else None
    if isinstance(node, CBinaryExpression):
        left, right = _render_c_expression(node.left, context), _render_c_expression(node.right, context)
        if left is None or right is None or not node.operator.strip(): return None
        return f"({left} {node.operator} {right})"
    return None


def _operand_map(c: TargetConstraintModel) -> dict[int, TargetOperandConstraint]:
    return {x.source_operand_index: x for x in c.operand_constraints}


def _body(op: TargetOperandConstraint) -> str | None:
    if op.gnu_constraint_body is not None:
        return op.gnu_constraint_body
    if op.requires_fixed_register:
        if is_forbidden_host_stack_frame_register(op.fixed_register_name):
            return None
        return "{" + op.fixed_register_name + "}" if op.fixed_register_name else None
    classes = op.allowed_classes
    # The contract must be unambiguous: renderer cannot pick a class itself.
    if len(classes) != 1:
        return None
    return {TargetOperandClass.GENERAL_REGISTER: "r", TargetOperandClass.MEMORY: "m", TargetOperandClass.IMMEDIATE: "i"}[next(iter(classes))]


def _output(op: TargetOperandConstraint, expression: str) -> GnuAsmOperand | None:
    if op.role not in {TargetOperandRole.OUTPUT, TargetOperandRole.READ_WRITE}:
        return None
    body = _body(op)
    if body is None:
        return None
    return GnuAsmOperand(("=" if op.role is TargetOperandRole.OUTPUT else "+") + ("&" if op.early_clobber else "") + body, expression)


def _input(op: TargetOperandConstraint, expression: str, output_indexes: Mapping[int, int]) -> GnuAsmOperand | None:
    if op.tied_to_source_operand_index is not None:
        index = output_indexes.get(op.tied_to_source_operand_index)
        return None if index is None else GnuAsmOperand(str(index), expression)
    if op.role not in {TargetOperandRole.INPUT, TargetOperandRole.READ_WRITE}:
        return None
    body = _body(op)
    return None if body is None else GnuAsmOperand(body, expression)


def _serialize_asm(node: GnuAsmNode, *, is_goto: bool) -> str:
    # Recipes hold logical assembly text.  Encode each C string special
    # character exactly once; in particular, do not inject a tab after a
    # newline because a logical template may already contain one.
    q = (
        node.template
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    operands = lambda xs: ", ".join(f'"{x.constraint}"({x.expression})' for x in xs)
    clobbers = ", ".join(f'"{x}"' for x in node.clobbers)
    head = "__asm__ goto" if is_goto else ("__asm__ volatile" if node.volatile else "__asm__")
    tail = " : " + ", ".join(node.goto_labels) if is_goto else ""
    return f'{head} ("{q}" : {operands(node.outputs)} : {operands(node.inputs)} : {clobbers}{tail});'


def _render_gnu(request: Phase6FRenderRequest, recipe: GnuInlineAsmRecipe, *, is_goto: bool) -> RenderedReplacement:
    a, ctx = request.approved_plan, request.renderer_context
    if a.constraints.lrsc_sequence_contract is not None:
        from .lrsc_target import recipe as registered_lrsc_recipe
        expected = registered_lrsc_recipe(a)
        if expected is None or recipe != expected[1]:
            return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
    if not request.target_environment.supports_gnu_inline_asm or request.target_environment.asm_dialect is not TargetAsmDialect.GNU_ATT:
        return _failure(request, RenderReasonCode.RENDERER_CAPABILITY_UNAVAILABLE, internal=False)
    if is_goto and not request.target_environment.supports_gnu_asm_goto:
        return _failure(request, RenderReasonCode.RENDERER_CAPABILITY_UNAVAILABLE, internal=False)
    if any(
        op.requires_fixed_register and is_forbidden_host_stack_frame_register(op.fixed_register_name)
        for op in a.constraints.operand_constraints
    ):
        return _failure(request, RenderReasonCode.HOST_STACK_FRAME_REGISTER_FORBIDDEN, internal=True)
    from .wide_integer_target import CONTRACT_BY_OPERATION, recipe as wide_recipe
    if a.plan.metadata.get("renderer_semantic_contract_id") in CONTRACT_BY_OPERATION.values():
        expected = wide_recipe(a)
        if expected is None or recipe != expected[1]:
            return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
    elif recipe.register_clobbers:
        return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
    ops = _operand_map(a.constraints); outputs = []
    for i in recipe.output_operand_indexes:
        op, binding = ops.get(i), _binding(ctx, i)
        if binding is not None and i in recipe.memory_dereference_operand_indexes:
            binding = f"*({binding})"
        rendered = None if op is None or binding is None else _output(op, binding)
        if rendered is None:return _failure(request, RenderReasonCode.OPERAND_BINDING_MISSING, internal=True)
        outputs.append(rendered)
    output_indexes = {i: n for n, i in enumerate(recipe.output_operand_indexes)}; inputs=[]
    for i in recipe.input_operand_indexes:
        op, binding = ops.get(i), _binding(ctx, i)
        if binding is not None and i in recipe.memory_dereference_operand_indexes:
            binding = f"*({binding})"
        rendered = None if op is None or binding is None else _input(op, binding, output_indexes)
        if rendered is None:
            code = RenderReasonCode.TIED_OUTPUT_MISSING if op is not None and op.tied_to_source_operand_index is not None else RenderReasonCode.OPERAND_BINDING_MISSING
            return _failure(request, code, internal=True)
        inputs.append(rendered)
    labels = tuple(item.label for item in recipe.label_bindings) if isinstance(recipe, GnuAsmGotoRecipe) else ()
    source_labels = getattr(a.constraints.structured_control_flow_contract, "asm_goto_labels", ())
    expected_labels = {(item.label, item.target_continuation_id) for item in source_labels}
    recipe_labels = {(item.label, item.target_continuation_id) for item in getattr(recipe, "label_bindings", ())}
    if is_goto and (not labels or not a.constraints.control_flow_constraint.preserve_asm_goto):
        return _failure(request, RenderReasonCode.LABEL_BINDING_MISSING, internal=True)
    if is_goto and (not expected_labels or expected_labels != recipe_labels):
        return _failure(request, RenderReasonCode.ASM_GOTO_LABEL_CONTRACT_MISMATCH, internal=True)
    clobbers = (() if not a.constraints.preserve_cc_clobber else ("cc",)) + (() if not a.constraints.memory_constraint.requires_memory_clobber else ("memory",))
    clobbers = recipe.register_clobbers + clobbers
    node = GnuAsmNode(recipe.template, a.constraints.preserve_volatile, tuple(outputs), tuple(inputs), clobbers, labels)
    return RenderedReplacement(RenderedReplacementKind.GNU_ASM_GOTO if is_goto else RenderedReplacementKind.GNU_INLINE_ASM, node, _serialize_asm(node, is_goto=is_goto), (), a.source_model_id, a.plan.plan_id, ctx.renderer_id, ctx.renderer_version)


def render_scalar_frame(storage_identifier, size, alignment, offset, width, signed_load, left, right):
    """Serialize the checked scalar slot, capturing input before writing output."""
    base = storage_identifier
    while base in left or base in right:
        base += "_"
    value = base + "_value"
    byte_count = width // 8
    result = value
    if width == 32 and signed_load:
        result = f"(((__UINT64_TYPE__){value} ^ 0x80000000ULL) - 0x80000000ULL)"
    return (
        f'{{ __attribute__((aligned({alignment}))) unsigned char '
        f'{base}[{size}]; __UINT{width}_TYPE__ {value} = ({right}); '
        f'__builtin_memcpy({base} + {offset}, &{value}, {byte_count}); '
        f'__builtin_memcpy(&{value}, {base} + {offset}, {byte_count}); '
        f'({left}) = {result}; }}'
    )


def _render_contract(request: Phase6FRenderRequest, contract: RendererContract) -> RenderedReplacement:
    a, ctx = request.approved_plan, request.renderer_context
    kind, p = contract.kind, contract.payload
    expected = {
        RendererContractKind.C_EXPRESSION: {TargetLoweringKind.C_EXPRESSION, TargetLoweringKind.C_STRUCTURED},
        RendererContractKind.C_BUILTIN: {TargetLoweringKind.C_BUILTIN}, RendererContractKind.GNU_INLINE_ASM: {TargetLoweringKind.X86_GNU_INLINE_ASM, TargetLoweringKind.X86_ATOMIC, TargetLoweringKind.X86_BARRIER},
        RendererContractKind.GNU_ASM_GOTO: {TargetLoweringKind.X86_GNU_INLINE_ASM, TargetLoweringKind.STRUCTURED_CONTROL_FLOW}, RendererContractKind.HELPER_CALL: {TargetLoweringKind.HELPER_CALL},
        RendererContractKind.STRUCTURED_CONTROL_FLOW: {TargetLoweringKind.STRUCTURED_CONTROL_FLOW},
        RendererContractKind.STACK_ADDRESS_REBINDING: {TargetLoweringKind.STACK_ADDRESS_REBINDING},
        RendererContractKind.VIRTUAL_PRIVATE_FRAME: {TargetLoweringKind.VIRTUAL_PRIVATE_FRAME},
        RendererContractKind.ABI_WRAPPER_CALL: {TargetLoweringKind.ABI_WRAPPER_CALL},
        RendererContractKind.PRIVILEGED_RUNTIME: {
            *_STRICT_PRIVILEGED_KINDS,
            TargetLoweringKind.PRIVILEGED_FUNCTIONAL_FALLBACK,
        },
    }
    if a.plan.kind not in expected.get(kind, set()): return _failure(request, RenderReasonCode.PLAN_KIND_CONTRACT_MISMATCH, internal=True)
    if kind is RendererContractKind.GNU_INLINE_ASM and isinstance(p, GnuInlineAsmRecipe): return _render_gnu(request, p, is_goto=False)
    if kind is RendererContractKind.GNU_ASM_GOTO and isinstance(p, GnuAsmGotoRecipe): return _render_gnu(request, p, is_goto=True)
    if kind is RendererContractKind.C_EXPRESSION and isinstance(p, CExpressionRecipe):
        result = _binding(ctx, p.result_operand_index) if p.result_operand_index is not None else None
        expression = _render_c_expression(p.expression, ctx)
        if expression is None:return _failure(request, RenderReasonCode.OPERAND_BINDING_MISSING, internal=True)
        text = f"{result} = {expression};" if result is not None else f"{expression};"
        return RenderedReplacement(RenderedReplacementKind.C_EXPRESSION, p, text, (), a.source_model_id, a.plan.plan_id, ctx.renderer_id, ctx.renderer_version)
    if kind is RendererContractKind.C_BUILTIN and isinstance(p, CBuiltinRecipe):
        if p.argument_sequence:
            args = [
                _binding(ctx, item.operand_index)
                if item.operand_index is not None else item.literal
                for item in p.argument_sequence
            ]
        else:
            args = [_binding(ctx, i) for i in p.argument_operand_indexes]
        if p.argument_sequence:
            for position,item in enumerate(p.argument_sequence):
                if item.address_of_lvalue and args[position] is not None:
                    args[position]="&("+args[position]+")"
                if item.object_type_operand_index is not None:
                    obj=_binding(ctx,item.object_type_operand_index)
                    if obj is None or args[position] is None:
                        return _failure(request,RenderReasonCode.OPERAND_BINDING_MISSING,internal=True)
                    if item.object_type_is_lvalue:obj='&('+obj+')'
                    args[position]='(__typeof__(*('+obj+')))('+args[position]+')'
        result = _binding(ctx, p.result_operand_index) if p.result_operand_index is not None else None
        if any(x is None for x in args) or (p.result_operand_index is not None and result is None): return _failure(request, RenderReasonCode.OPERAND_BINDING_MISSING, internal=True)
        call = p.builtin_identifier + "(" + ", ".join(args) + ")"
        atomic_contract = a.constraints.c_builtin_constraint
        if p.result_projection not in {'identity','sign_extend_32_to_64'}:
            return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
        if p.result_projection=='sign_extend_32_to_64':
            call='(__INT64_TYPE__)(__INT32_TYPE__)('+call+')'
        text = f"{result} = {call};" if result else f"{call};"
        atomic_contract = a.constraints.c_builtin_constraint
        atomic_kind = getattr(getattr(atomic_contract,'kind',None),'value','') in {'atomic_load','atomic_store','atomic_rmw'}
        if atomic_kind:
            if p.result_projection!=atomic_contract.result_projection:
                return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
            for argument in p.argument_sequence:
                expected_object=(atomic_contract.object_operand_index if argument.operand_index==atomic_contract.value_operand_index
                    and atomic_contract.input_truncation=='low_bits' else None)
                expected_address=argument.operand_index==atomic_contract.object_operand_index and atomic_contract.object_address_of_lvalue
                if (argument.address_of_lvalue!=expected_address or
                        argument.object_type_is_lvalue!=(expected_object is not None and atomic_contract.object_address_of_lvalue)):
                    return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
                if argument.object_type_operand_index!=expected_object:
                    return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
        if type(p.compiler_barrier_shell) is not bool or atomic_kind != p.compiler_barrier_shell:
            return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
        from .atomic_extrema import COMPARE_EXCHANGE, EXTREMA_CONTRACTS, render_retry
        if atomic_contract is not None and atomic_contract.semantic_contract_id in EXTREMA_CONTRACTS.values():
            from .phase6f_contract_registry import _atomic_public_builtin_recipe
            expected = _atomic_public_builtin_recipe(a)
            if (expected is None or p != expected[1] or p.builtin_identifier != COMPARE_EXCHANGE
                    or len(args) != 3):
                return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
            text = render_retry(atomic_contract, args[0], args[1], result, args[2])
            if text is None:
                return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
        elif p.compiler_barrier_shell:
            text = '{ __atomic_signal_fence(__ATOMIC_SEQ_CST); ' + text + ' __atomic_signal_fence(__ATOMIC_SEQ_CST); }'
        return RenderedReplacement(RenderedReplacementKind.C_BUILTIN, p, text, (), a.source_model_id, a.plan.plan_id, ctx.renderer_id, ctx.renderer_version)
    if kind is RendererContractKind.HELPER_CALL and isinstance(p, HelperCallRecipe):
        if a.constraints.helper_abi_contract is None:return _failure(request, RenderReasonCode.HELPER_CONTRACT_MISSING, internal=True)
        args=[_binding(ctx,i) for i in p.argument_operand_indexes]; result=_binding(ctx,p.result_operand_index) if p.result_operand_index is not None else None
        if any(x is None for x in args) or (p.result_operand_index is not None and result is None):return _failure(request,RenderReasonCode.OPERAND_BINDING_MISSING,internal=True)
        call=p.helper_symbol+"("+", ".join(args)+")"
        return RenderedReplacement(RenderedReplacementKind.HELPER_CALL,p,(f"{result} = {call};" if result else f"{call};"),(),a.source_model_id,a.plan.plan_id,ctx.renderer_id,ctx.renderer_version)
    if kind is RendererContractKind.STRUCTURED_CONTROL_FLOW and isinstance(p, StructuredControlFlowRecipe):
        if not a.constraints.control_flow_constraint.preserve_control_flow:return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
        if not p.statements:return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
        contract = a.constraints.structured_control_flow_contract
        expected_labels = {(item.label, item.target_continuation_id) for item in getattr(contract, "asm_goto_labels", ())}
        recipe_labels = {(item.label, item.target_continuation_id) for item in p.label_bindings}
        if expected_labels != recipe_labels:
            return _failure(request, RenderReasonCode.ASM_GOTO_LABEL_CONTRACT_MISMATCH, internal=True)
        return RenderedReplacement(RenderedReplacementKind.STRUCTURED_CONTROL_FLOW,p,"\n".join(item.text for item in p.statements),(),a.source_model_id,a.plan.plan_id,ctx.renderer_id,ctx.renderer_version)
    if kind is RendererContractKind.STACK_ADDRESS_REBINDING and isinstance(p, StackAddressRebindingRecipe):
        rebinding = a.constraints.stack_rebinding_constraint
        if rebinding is None or not rebinding.forbids_host_stack_pointer_mutation or not p.use_memcpy:
            return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
        objects = ctx.stack_object_bindings or {}
        statements = []
        for access in rebinding.accesses:
            obj, value = objects.get(access.c_lvalue_binding_id), _binding(ctx, access.value_operand_index)
            if not isinstance(obj, str) or not obj.strip() or value is None or access.width_bits not in {8,16,32,64}:
                return _failure(request, RenderReasonCode.OPERAND_BINDING_MISSING, internal=True)
            n = access.width_bits // 8
            address = f"((const unsigned char *)({obj}) + {access.byte_offset})"
            if access.access.value == "load": statements.append(f"memcpy(&({value}), {address}, {n});")
            elif access.access.value == "store": statements.append(f"memcpy((unsigned char *)({obj}) + {access.byte_offset}, &({value}), {n});")
            else: return _failure(request, RenderReasonCode.RENDERER_CAPABILITY_UNAVAILABLE, internal=False)
        return RenderedReplacement(RenderedReplacementKind.STACK_ADDRESS_REBINDING,p," ".join(statements),(),a.source_model_id,a.plan.plan_id,ctx.renderer_id,ctx.renderer_version)
    if kind is RendererContractKind.VIRTUAL_PRIVATE_FRAME and isinstance(p, VirtualPrivateFrameRecipe):
        vf=a.constraints.virtual_private_frame_constraint
        if (vf is None or not p.explicit_host_stack_pointer_mutation_forbidden or
                vf.frame_size_bytes != p.frame_size_bytes or vf.required_alignment_bytes != p.required_alignment_bytes or
                not vf.forbids_explicit_host_stack_pointer_mutation or not vf.forbids_frame_address_builtin):
            return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
        if p.bound_scalar_storage:
            if not vf.scalar_effects_closed or len(vf.accesses) != 2:
                return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
            store, load = vf.accesses
            left, right = _binding(ctx, load.value_operand_index), _binding(ctx, store.value_operand_index)
            if (left is None or right is None or store.access.value != "store"
                    or load.access.value != "load" or store.width_bits not in (32, 64)
                    or load.width_bits != store.width_bits or type(load.signed_load) is not bool
                    or store.byte_offset != load.byte_offset):
                return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
            text = render_scalar_frame(p.storage_identifier, p.frame_size_bytes,
                p.required_alignment_bytes, store.byte_offset, store.width_bits,
                load.signed_load, left, right)
            return RenderedReplacement(RenderedReplacementKind.VIRTUAL_PRIVATE_FRAME,p,text,(),
                                       a.source_model_id,a.plan.plan_id,ctx.renderer_id,ctx.renderer_version)
        statements=[]
        for access in vf.accesses:
            value=_binding(ctx,access.value_operand_index)
            if value is None or access.width_bits not in {8,16,32,64}:
                return _failure(request,RenderReasonCode.OPERAND_BINDING_MISSING,internal=True)
            n=access.width_bits//8; base=p.storage_identifier
            if access.access.value == "store": statements.append(f"memcpy({base} + {access.byte_offset}, &({value}), {n});")
            elif access.access.value == "load": statements.append(f"memcpy(&({value}), {base} + {access.byte_offset}, {n});")
            else:return _failure(request,RenderReasonCode.RENDERER_CAPABILITY_UNAVAILABLE,internal=False)
        text="{ _Alignas("+str(p.required_alignment_bytes)+") unsigned char "+p.storage_identifier+"["+str(p.frame_size_bytes)+"]; "+" ".join(statements)+" }"
        return RenderedReplacement(RenderedReplacementKind.VIRTUAL_PRIVATE_FRAME,p,text,(),a.source_model_id,a.plan.plan_id,ctx.renderer_id,ctx.renderer_version)
    if kind is RendererContractKind.ABI_WRAPPER_CALL and isinstance(p, AbiWrapperCallRecipe):
        constraint=a.constraints.abi_wrapper_constraint
        if constraint is None or constraint.wrapper_contract.contract_id != p.contract_id or constraint.wrapper_contract.target_wrapper_symbol != p.wrapper_symbol:
            return _failure(request,RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT,internal=True)
        args=[_binding(ctx,i) for i in p.argument_operand_indexes]; outs=[_binding(ctx,i) for i in p.return_operand_indexes]
        if any(x is None for x in args+outs) or len(outs)>1:
            return _failure(request,RenderReasonCode.OPERAND_BINDING_MISSING,internal=True)
        call=p.wrapper_symbol+"("+", ".join(args)+")"
        text=(f"{outs[0]} = {call};" if outs else f"{call};")
        return RenderedReplacement(RenderedReplacementKind.ABI_WRAPPER_CALL,p,text,(),a.source_model_id,a.plan.plan_id,ctx.renderer_id,ctx.renderer_version)
    if kind is RendererContractKind.PRIVILEGED_RUNTIME and isinstance(p, PrivilegedRuntimeRecipe):
        constraint = (
            a.constraints.privileged_runtime_constraint
            if a.plan.kind in _STRICT_PRIVILEGED_KINDS
            else a.constraints.privileged_functional_constraint
        )
        if constraint is None:
            return _failure(request, RenderReasonCode.PRIVILEGED_RECIPE_INCONSISTENT, internal=True)
        semantic = (
            constraint.runtime_contract
            if a.plan.kind in _STRICT_PRIVILEGED_KINDS
            else constraint.fallback_contract
        )
        expected_identifier = (
            semantic.runtime_symbol
            if a.plan.kind in _STRICT_PRIVILEGED_KINDS
            else semantic.implementation_id
        )
        libraries = (() if semantic.required_library is None else (semantic.required_library,))
        if (
            p.semantic_contract_id != semantic.semantic_contract_id
            or p.callable_identifier != expected_identifier
            or p.argument_operand_indexes != semantic.argument_operand_indexes
            or p.result_operand_indexes != semantic.result_operand_indexes
            or p.required_headers != semantic.required_headers
            or p.required_libraries != libraries
            or p.source_registry_version != constraint.registry_version
        ):
            return _failure(request, RenderReasonCode.PRIVILEGED_RECIPE_INCONSISTENT, internal=True)
        args = [_binding(ctx, index) for index in p.argument_operand_indexes]
        results = [_binding(ctx, index) for index in p.result_operand_indexes]
        if any(item is None for item in args + results) or len(results) > 1:
            return _failure(request, RenderReasonCode.OPERAND_BINDING_MISSING, internal=True)
        call = p.callable_identifier + "(" + ", ".join(args) + ")"
        text = f"{results[0]} = {call};" if results else f"{call};"
        rendered_kind = (
            RenderedReplacementKind.PRIVILEGED_RUNTIME_ADAPTER
            if a.plan.kind in _STRICT_PRIVILEGED_KINDS
            else RenderedReplacementKind.PRIVILEGED_FUNCTIONAL_FALLBACK
        )
        if audit_privileged_emitted_text(
            text, expected_callable_identifier=p.callable_identifier
        ):
            return _failure(request, RenderReasonCode.PRIVILEGED_EMITTED_TEXT_FORBIDDEN, internal=True)
        return RenderedReplacement(
            rendered_kind, p, text, (), a.source_model_id, a.plan.plan_id,
            ctx.renderer_id, ctx.renderer_version,
            renderer_contract_id=p.renderer_contract_id,
            required_headers=p.required_headers,
            required_libraries=p.required_libraries,
            runtime_manifest_id=p.manifest_id,
            runtime_manifest_version=p.manifest_version,
        )
    return _failure(request, RenderReasonCode.RENDERER_CAPABILITY_UNAVAILABLE, internal=False)


def render_approved_target_lowering(request: Phase6FRenderRequest) -> RenderedReplacement:
    """Render exactly one approved plan; never reselect or synthesize semantics."""
    if not isinstance(request, Phase6FRenderRequest):
        raise TypeError("Phase 6F requires Phase6FRenderRequest")
    error = _validate(request)
    if error is not None:return _failure(request, error, internal=error not in {RenderReasonCode.RENDERER_CAPABILITY_UNAVAILABLE})
    contract = request.renderer_context.contracts_by_plan_id.get(request.approved_plan.plan.plan_id)
    if contract is None:return _failure(request, RenderReasonCode.RENDERER_CONTRACT_MISSING, internal=True)
    if contract.plan_id != request.approved_plan.plan.plan_id:return _failure(request, RenderReasonCode.CONSTRAINT_CONTRACT_INCONSISTENT, internal=True)
    if not contract.required_features.issubset(request.target_environment.available_features):return _failure(request, RenderReasonCode.RENDERER_CAPABILITY_UNAVAILABLE, internal=False)
    rendered = _render_contract(request, contract)
    # The registry-resolved contract is the authority for the rendering
    # recipe.  Individual renderers must not have to copy this provenance
    # field (and historically most non-privileged renderers did not).
    if rendered.emitted_text is not None:
        rendered = replace(rendered, renderer_contract_id=contract.contract_id)
    if rendered.emitted_text is not None and audit_translator_emitted_target_registers(rendered.emitted_text):
        return _failure(request, RenderReasonCode.HOST_STACK_FRAME_REGISTER_FORBIDDEN, internal=True)
    return rendered


def render_final_selection_result(
    selection: FinalSelectionResult,
    *,
    target_environment: TargetEnvironment,
    renderer_context: RendererContext,
) -> RenderedReplacement:
    """Encode a Phase-6E final result without reopening candidate selection."""
    if not isinstance(selection, FinalSelectionResult):
        raise TypeError("Phase 6F requires FinalSelectionResult")
    if selection.kind is FinalSelectionKind.SELECTED:
        if selection.selected_plan is None:
            return RenderedReplacement(RenderedReplacementKind.INTERNAL_ERROR, None, None, (RenderReasonCode.SELECTION_RESULT_INCONSISTENT,), "", None, renderer_context.renderer_id, renderer_context.renderer_version)
        return render_approved_target_lowering(Phase6FRenderRequest(selection.selected_plan, target_environment, renderer_context))
    if selection.kind is FinalSelectionKind.KEEP:
        text = "/* translator: keep-original\n * source_fragment: " + renderer_context.source_fragment_id + "\n */"
        return RenderedReplacement(RenderedReplacementKind.KEEP_ANNOTATION, text, text, (), "", None, renderer_context.renderer_id, renderer_context.renderer_version)
    if selection.kind is FinalSelectionKind.UNSUPPORTED:
        code = selection.primary_reason_code or "phase6e.no_approved_plan"
        reasons = ", ".join((code,) + selection.secondary_reason_codes)
        text = "/* translator unsupported\n * codes: " + reasons + "\n * source_fragment: " + renderer_context.source_fragment_id + "\n */"
        return RenderedReplacement(RenderedReplacementKind.UNSUPPORTED_DIAGNOSTIC, text, text, (), "", None, renderer_context.renderer_id, renderer_context.renderer_version)
    return RenderedReplacement(RenderedReplacementKind.INTERNAL_ERROR, None, None, (RenderReasonCode.SELECTION_RESULT_INCONSISTENT,), "", None, renderer_context.renderer_id, renderer_context.renderer_version)
