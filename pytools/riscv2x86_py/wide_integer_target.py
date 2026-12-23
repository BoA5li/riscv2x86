"""Registered x86 high-product contracts for Phase 6C/6D/6F.

The target recipe consumes both GNU inputs before writing the sole output.
RAX/RDX are internal clobbers, so the allocator cannot place a live input in
either. No C helper, stack access or hidden call is introduced.
"""
from functools import lru_cache
import json

from . import division_target

CONTRACT='x86.gnu-att.gpr.unsigned-multiply-high.u32-u64.v1'
SIGNED_CONTRACT = 'x86.gnu-att.gpr.signed-multiply-high.u32-u64.v1'
MIXED_CONTRACT = 'x86.gnu-att.gpr.mixed-multiply-high.u32-u64.v1'
LITERAL_CONTRACT = 'x86.gnu-att.gpr.integer-literal.u32-u64.v1'
WORD_CONTRACT = 'x86.gnu-att.gpr.word-binary-sign-extend.u64.v1'
WORD_OPERATIONS = {
    'word_add_sign_extend': 'addl',
    'word_sub_sign_extend': 'subl',
    'word_mul_sign_extend': 'imull',
    'word_shl_sign_extend': 'shll',
    'word_shr_sign_extend': 'shrl',
    'word_sar_sign_extend': 'sarl',
}
WORD_SHIFTS = frozenset({"word_shl_sign_extend", "word_shr_sign_extend", "word_sar_sign_extend"})
ORDERED_OPERATIONS = frozenset({'mixed_multiply_high', *WORD_OPERATIONS, *division_target.KINDS})
CONTRACT_BY_OPERATION = {
    'unsigned_multiply_high': CONTRACT,
    'signed_multiply_high': SIGNED_CONTRACT,
    'mixed_multiply_high': MIXED_CONTRACT,
    'integer_literal': LITERAL_CONTRACT,
    'copy': 'x86.gnu-att.gpr.scalar-effects.v1',
    'unsigned_mul': 'x86.gnu-att.gpr.scalar-effects.v1',
    'no_effect': 'x86.gnu-att.gpr.scalar-effects.v1',
    **dict.fromkeys(WORD_OPERATIONS, WORD_CONTRACT),
    **dict.fromkeys(division_target.KINDS, division_target.CONTRACT),
}
CLOBBERS=('rax','rdx')
MIXED_CLOBBERS = (*CLOBBERS, 'rcx')


RW_SHIFTS = {"shift_left_immediate": "shl", "shift_right_logical_immediate": "shr",
             "shift_right_arithmetic_immediate": "sar"}
RW_COMPARE = {"signed_less": "l", "unsigned_less": "b", "signed_less_equal": "le",
              "unsigned_less_equal": "be", "equal": "e", "not_equal": "ne"}
RW_KINDS = frozenset(RW_SHIFTS) | frozenset(RW_COMPARE)
SCALAR = CONTRACT_BY_OPERATION["unsigned_mul"]


ALU = {"unsigned_add": "add", "unsigned_sub": "sub", "bit_and": "and",
       "bit_or": "or", "bit_xor": "xor", "unsigned_mul": "imul"}
VARIABLE = {"shift_left_register": "shl", "shift_right_logical_register": "shr",
            "shift_right_arithmetic_register": "sar"}
MATCHED = set(ALU) | set(VARIABLE) | set(RW_COMPARE)


def matched_left(value, model):
    if model is None or value.kind.value not in MATCHED:
        return False
    ops = model.operands.operands
    return (value.result_operand_index == 0 and value.input_operand_indexes == (1, 2)
            and tuple(getattr(o, "constraint", "") for o in model.shell.all_operands) == ("=r", "0", "r")
            and tuple(op.source_operand_index for op in ops) == (0, 1, 2)
            and tuple(op.tied_to_source_operand_index for op in ops) == (None, 0, None)
            and not any(op.early_clobber or op.fixed_register_name for op in ops))


def contract_for(value, model=None):
    if value is None:
        return None
    kind = value.kind.value
    if matched_left(value, model):
        return SCALAR
    if kind in RW_KINDS and value.input_operand_indexes[:1] == (value.result_operand_index,):
        return SCALAR
    return CONTRACT_BY_OPERATION.get(kind)


def register_clobbers(kind, immediate=None):
    if kind in VARIABLE:
        return ("rcx",)
    if kind in RW_KINDS or kind in ALU:
        return ()
    if kind in {"integer_literal", "copy", "unsigned_mul", "no_effect"}:
        return ()
    if kind in division_target.KINDS:
        return division_target.clobbers(kind)
    if kind in WORD_SHIFTS and immediate is None:
        return ("rax", "rcx")
    if kind in WORD_OPERATIONS:
        return ('rax',)
    return MIXED_CLOBBERS if kind == 'mixed_multiply_high' else CLOBBERS


def valid_word_immediate(kind, value):
    return type(value) is int and (
        (kind == "word_add_sign_extend" and -(1 << 31) <= value < (1 << 31))
        or (kind in WORD_SHIFTS and 0 <= value <= 31)
    )


def applicability_failures(model):
    from .source_model import SourceOperandAccess, SourceOperandKind

    operation = model.value_operation
    if operation is None:
        return ('value_operation_missing',)
    kind = operation.kind.value
    immediate = operation.immediate_value
    expected_inputs = {"copy": 1, "no_effect": 0}.get(kind, 2)
    valid_immediate = immediate is None
    expected_mask = 31 if kind in WORD_SHIFTS and immediate is None else None
    if kind in VARIABLE:
        expected_mask = model.xlen - 1
    if immediate is not None:
        expected_inputs = 1
        valid_immediate = valid_word_immediate(kind, immediate)
    if kind in RW_SHIFTS:
        expected_inputs = 1
        valid_immediate = type(immediate) is int and 0 <= immediate < model.xlen
    if kind == "integer_literal":
        expected_inputs = 0
        valid_immediate = type(immediate) is int and 0 <= immediate < (1 << model.xlen)
    failures = [
        reason for reason, failed in (
            ('value_operation_incomplete', not operation.complete),
            ('value_operation_unknown_integer_contract',
             contract_for(operation, model) is None),
            ('value_operation_operand_shape_unsupported',
             not valid_immediate or len(operation.input_operand_indexes) != expected_inputs
             or operation.temporary_operand_index is not None or operation.shift_count_mask != expected_mask),
            ('operand_model_incomplete', not model.operands.complete),
            ('operation_model_incomplete', not model.operation.complete),
            ('implicit_state_model_incomplete', not model.implicit_state.complete),
            ('operation_not_register_only', model.operation.kind.value != 'register_only'),
            ('trap_freedom_unconfirmed', model.operation.may_trap is not False),
            ('control_flow_present', model.operation.has_control_flow or model.operation.has_call
             or model.operation.has_return is not False),
            ('memory_atomic_or_barrier_effect_present',
             model.operation.reads_memory or model.operation.writes_memory or model.memory.reads_memory
             or model.memory.writes_memory or model.atomic.present or model.barrier.present),
            ('inline_asm_shell_unsupported',
             model.shell.has_asm_goto or model.shell.has_memory_clobber
             or any(clobber != 'cc' for clobber in model.shell.clobbers)),
            ('stack_or_frame_register_effect_present',
             model.registers.reads_or_writes_stack_pointer or model.registers.reads_or_writes_frame_pointer
             or model.implicit_state.reads_stack_pointer or model.implicit_state.writes_stack_pointer
             or model.implicit_state.reads_frame_pointer or model.implicit_state.writes_frame_pointer),
            ('implicit_machine_state_effect_present',
             model.implicit_state.reads_implicit_machine_state or model.implicit_state.writes_implicit_machine_state
             or model.implicit_state.reads_special_register_names or model.implicit_state.writes_special_register_names),
            ('operand_relation_unconfirmed', not model.operand_relation_identity or model.operand_relation_error),
        ) if failed
    ]
    by_index = {operand.source_operand_index: operand for operand in model.operands.operands}
    from .wide_integer_source import word_immediate_matches

    immediate_slots = {
        index for index, operand in by_index.items() if operand.kind is SourceOperandKind.IMMEDIATE
    }
    # The compiler-evaluated constant is already bound to the decoded value.
    # The GNU input is emitted once, so its expression need not be repeatable.
    if len(immediate_slots) > 1 or any(
            not word_immediate_matches(kind, immediate, by_index[index].compiler_immediate_value)
            or by_index[index].access is not SourceOperandAccess.INPUT
            or not by_index[index].compiler_integer_type_complete
            or by_index[index].expression is None or not by_index[index].expression.c_type_id
            or not by_index[index].expression.is_side_effect_free
            or by_index[index].early_clobber or by_index[index].fixed_register_name
            or by_index[index].tied_to_source_operand_index is not None
            for index in immediate_slots):
        failures.append('compiler_immediate_binding_mismatch')
    if kind == "no_effect":
        if by_index or operation.result_operand_index is not None or not model.shell.is_volatile:
            failures.append("operand_free_volatile_contract_required")
        return tuple(failures)
    order = (operation.result_operand_index, *operation.input_operand_indexes)
    result_reads_input = operation.result_operand_index in operation.input_operand_indexes
    if (len(set(operation.input_operand_indexes)) != expected_inputs
            or set(order) != set(by_index) - immediate_slots):
        return (*failures, 'operand_index_binding_mismatch')
    if kind == 'unsigned_mul' and not result_reads_input and not matched_left(operation, model):
        if (any(o.tied_to_source_operand_index is not None for o in by_index.values())
                or model.operand_permutations != (tuple(range(len(by_index))),)):
            failures.append("independent_product_relation_unsupported")
    if kind == 'unsigned_mul' and result_reads_input and operation.input_operand_indexes[0] != order[0]:
        failures.append('multiply_requires_read_write_left_operand')
    width = by_index[order[0]].width_bits
    allowed_widths = (64,) if operation.kind.value in WORD_OPERATIONS or operation.kind.value in division_target.KINDS else (32, 64)
    if width not in allowed_widths or model.xlen != width:
        failures.append('output_width_unsupported')
    for index in dict.fromkeys(order):
        operand = by_index[index]
        prefix = f'operand:{index}:'
        failures.extend(prefix + reason for reason, failed in (
            ('register_operand_required', operand.kind is not SourceOperandKind.REGISTER),
            ('width_mismatch', operand.width_bits != width),
            ('compiler_integer_type_incomplete', not operand.compiler_integer_type_complete),
            ('fixed_register_unsupported', operand.fixed_register_name and kind not in (set(division_target.KINDS) | {'signed_multiply_high', 'unsigned_multiply_high'})),
            ('tied_operand_unsupported', operand.tied_to_source_operand_index is not None
             and (index == order[0] or operand.tied_to_source_operand_index != order[0]
                  or result_reads_input or by_index[order[0]].early_clobber)),
        ) if failed)
        if index == order[0]:
            expected_access = (SourceOperandAccess.READ_WRITE if result_reads_input
                               else SourceOperandAccess.OUTPUT)
            if (operand.access is not expected_access or operand.lvalue is None
                    or not operand.lvalue.is_modifiable or not operand.lvalue.c_type_id):
                failures.append(prefix + 'modifiable_typed_output_required')
            # The GNU renderer retains this write-only lvalue as one output
            # operand. Its address computation need not be repeatable.
            shell_operands = model.shell.all_operands
            compiler_type = shell_operands[index].compiler_type if index < len(shell_operands) else None
            if compiler_type is None or not compiler_type.side_effect_free:
                failures.append(prefix + 'output_side_effect_freedom_unconfirmed')
            if result_reads_input and (
                    not operand.read_before_write or not operand.compiler_expression_evaluation_complete
                    or operand.expression is None or not operand.expression.is_repeatable):
                failures.append(prefix + 'read_write_lvalue_evaluation_unproved')
        else:
            if not operand.compiler_expression_evaluation_complete:
                failures.append(prefix + 'compiler_expression_evaluation_incomplete')
            if (operand.access is not SourceOperandAccess.INPUT or operand.expression is None
                    or not operand.expression.c_type_id):
                failures.append(prefix + 'typed_input_required')
            if operand.expression is not None and not operand.expression.is_side_effect_free:
                failures.append(prefix + 'input_side_effect_freedom_unconfirmed')
            if operand.expression is not None and not operand.expression.is_repeatable:
                failures.append(prefix + 'input_repeatability_unconfirmed')
            if operand.early_clobber:
                failures.append(prefix + 'input_early_clobber_unsupported')
    identity = tuple(range(len(by_index)))
    if (len(operation.input_operand_indexes) == 2 and not result_reads_input
            and not any(item.tied_to_source_operand_index is not None for item in by_index.values())):
        # Only distinct standalone inputs may be permuted.
        swap = list(identity)
        first, second = operation.input_operand_indexes
        if first not in identity or second not in identity:
            failures.append('operand_permutation_indexes_unsupported')
        else:
            swap[first], swap[second] = swap[second], swap[first]
            if not model.operand_permutations:
                failures.append('operand_permutations_missing')
            elif not all(
                perm == identity or (
                    operation.kind.value not in ORDERED_OPERATIONS and perm == tuple(swap)
                )
                for perm in model.operand_permutations
            ):
                failures.append('operand_permutation_unsupported')
    elif model.operand_permutations != (identity,):
        failures.append("operand_permutation_unsupported")
    return tuple(failures)


def applicable(model):
    return not applicability_failures(model)


def derive(s,plan,env):
    from .phase6c_constraints import (TargetConstraintModel,TargetConstraintDerivationResult as R,
        TargetConstraintReasonCode as E,TargetOperandConstraint,TargetOperandRole as Role,TargetOperandClass as Class)
    from .c_module.phase6c_x86_gnu_inline_asm import X86GprOperandContract,X86OperandRole,X86GnuInlineAsmContract
    from .source_model_diagnostics import constraint_details
    if not env.supports_gnu_inline_asm or 'x86:gpr_inline_asm' not in env.available_features:
        return R.failure(plan_id=plan.plan_id,reason_codes=(E.X86_INLINE_ASM_FEATURE_UNAVAILABLE,))
    failures = applicability_failures(s)
    if failures:
        details = constraint_details(s)
        details['wideIntegerApplicabilityFailures'] = json.dumps(failures)
        return R.failure(plan_id=plan.plan_id, reason_codes=(E.X86_INLINE_ASM_SOURCE_INCOMPLETE,),
                         details=details)
    if plan.metadata.get('renderer_semantic_contract_id') != contract_for(s.value_operation, s):
        return R.failure(plan_id=plan.plan_id, reason_codes=(E.X86_INLINE_ASM_SOURCE_INCOMPLETE,))
    if plan.metadata.get('semantic_input_indexes') != s.value_operation.input_operand_indexes:
        return R.failure(plan_id=plan.plan_id, reason_codes=(E.X86_INLINE_ASM_SOURCE_INCOMPLETE,))
    from .source_model import SourceOperandKind

    operands=[];target=[]
    for o in s.operands.operands:
        immediate_input = o.kind is SourceOperandKind.IMMEDIATE
        output=o.source_operand_index==s.value_operation.result_operand_index
        read_write = output and o.source_operand_index in s.value_operation.input_operand_indexes
        role = (X86OperandRole.READ_WRITE if read_write
                else X86OperandRole.OUTPUT if output else X86OperandRole.INPUT)
        target_role = (Role.READ_WRITE if read_write else Role.OUTPUT if output else Role.INPUT)
        typ=o.lvalue.c_type_id if output else o.expression.c_type_id
        # MOV writes the independent destination before IMUL consumes RHS.
        early = o.early_clobber or (output and not read_write and not matched_left(s.value_operation, s)
                                    and s.value_operation.kind.value == "unsigned_mul")
        operands.append(X86GprOperandContract(o.source_operand_index,role,o.width_bits,o.signedness.value,
            typ,'zero_extend' if o.width_bits==32 else 'preserve',
            tied_to_source_operand_index=o.tied_to_source_operand_index, early_clobber=early,
            immediate=immediate_input))
        target.append(TargetOperandConstraint(o.source_operand_index,target_role,
            frozenset({Class.IMMEDIATE if immediate_input else Class.GENERAL_REGISTER}),o.tied_to_source_operand_index,
            early,o.width_bits,o.signedness,False,None,'i' if immediate_input else 'r'))
    clobbers = register_clobbers(s.value_operation.kind.value, s.value_operation.immediate_value)
    cc = s.shell.has_cc_clobber or s.value_operation.kind.value not in {"copy", "no_effect"}
    contract=X86GnuInlineAsmContract(tuple(operands),s.shell.is_volatile,cc,'x86:gpr_inline_asm',
        s.value_operation.kind,immediate_value=s.value_operation.immediate_value,implicit_clobbers=clobbers,operand_relation_identity=s.operand_relation_identity,
        allowed_operand_permutations=s.operand_permutations)
    return R.succeeded(TargetConstraintModel(plan_id=plan.plan_id,environment=env,
        operand_constraints=tuple(target),x86_gnu_inline_asm_contract=contract,
        preserve_volatile=s.shell.is_volatile,preserve_cc_clobber=cc))


@lru_cache(maxsize=4)
def bitvector_lemma(width, signed=False):
    """Independent bitvector check of high projection and input commutation.

    Unknown/timeout/dependency failure never approves. This lemma is about the
    registered finite target operation, not an arbitrary emitted instruction.
    """
    if width not in (32,64):return False
    try:
        import z3
        a,b=z3.BitVecs('wide_left wide_right',width)
        extend = z3.SignExt if signed else z3.ZeroExt
        product=extend(width,a)*extend(width,b)
        source=z3.Extract(2*width-1,width,product)
        target=z3.Extract(width-1,0,z3.LShR(product,width))
        swapped=z3.Extract(2*width-1,width,extend(width,b)*extend(width,a))
        solver=z3.Solver();solver.set(timeout=2000)
        solver.add(z3.Or(source!=target,source!=swapped))
        return solver.check()==z3.unsat
    except ImportError:return False


@lru_cache(maxsize=2)
def mixed_bitvector_lemma(width):
    """Prove sign correction in stages without bit-blasting a wide multiplier."""
    if width not in (32, 64):
        return False
    try:
        import z3
    except ImportError:
        return False

    left, right = z3.BitVecs('mixed_left mixed_right', width)
    unsigned_left, unsigned_right = (z3.ZeroExt(width, item) for item in (left, right))
    sign_mask = left >> (width - 1)
    correction = -(sign_mask & right)
    shift = z3.ZeroExt(width, sign_mask) << width
    correction_shift = z3.ZeroExt(width, correction) << width
    product = z3.BitVec('mixed_unsigned_product', 2 * width)
    high = lambda value: z3.Extract(2 * width - 1, width, value)

    # The ring identity is checked by polynomial normalization. The other
    # identities establish sign extension, the mask, and the high-half sum.
    a, b, delta = z3.BitVecs("mixed_ring_a mixed_ring_b mixed_ring_delta", 2 * width)
    lhs = z3.simplify((a + delta) * b, som=True)
    rhs = z3.simplify(a * b + delta * b, som=True)
    if not z3.eq(lhs, rhs):
        return False
    solver = z3.Solver()
    solver.set(timeout=2000)
    solver.add(z3.Or(
        z3.SignExt(width, left) != unsigned_left + shift,
        shift * unsigned_right != correction_shift,
        high(product + correction_shift) != high(product) + correction,
    ))
    return solver.check() == z3.unsat


@lru_cache(maxsize=len(WORD_OPERATIONS))
def word_binary_lemma(kind):
    """Check the low-word result and explicit sign-extension of the target."""
    import operator
    operations = {
        'word_add_sign_extend': operator.add,
        'word_sub_sign_extend': operator.sub,
        'word_mul_sign_extend': operator.mul,
    }
    try:
        import z3
    except ImportError:
        return False

    left, right = z3.BitVecs('word_left word_right', 32)
    if kind in WORD_SHIFTS:
        apply = {
            'word_shl_sign_extend': operator.lshift,
            'word_shr_sign_extend': z3.LShR,
            'word_sar_sign_extend': operator.rshift,
        }[kind]
        # RISC-V masks the word count to 5 bits. x86 word shifts use
        # the low 5 bits of their count, including when supplied via CL.
        low = apply(left, right & 31)
        target = apply(left, z3.ZeroExt(27, z3.Extract(4, 0, right)))
    else:
        apply = operations[kind]
        low = z3.Extract(31, 0, apply(z3.ZeroExt(32, left), z3.ZeroExt(32, right)))
        target = apply(left, right)
    target_extended = z3.Concat(z3.If(target < 0, z3.BitVecVal(-1, 32), z3.BitVecVal(0, 32)), target)
    solver = z3.Solver()
    solver.set(timeout=2000)
    solver.add(z3.SignExt(32, low) != target_extended)
    return solver.check() == z3.unsat


@lru_cache(maxsize=256)
def scalar_lemma(kind, width, count=None):
    if width not in (32, 64):
        return False
    try:
        import z3
    except ImportError:
        return False
    a, b = z3.BitVecs("scalar_left scalar_right", width)
    if kind in VARIABLE:
        n = b & (width - 1)
        cl = z3.ZeroExt(width - 8, z3.Extract(7, 0, b)) & (width - 1)
        source = {"shift_left_register": a << n, "shift_right_logical_register": z3.LShR(a, n),
                  "shift_right_arithmetic_register": a >> n}[kind]
        target = {"shl": a << cl, "shr": z3.LShR(a, cl), "sar": a >> cl}[VARIABLE[kind]]
    elif kind in ALU and kind != "unsigned_mul":
        source = {"unsigned_add": a+b, "unsigned_sub": a-b, "bit_and": a&b,
                  "bit_or": a|b, "bit_xor": a^b}[kind]
        target = {"add": a+b, "sub": a-b, "and": a&b, "or": a|b, "xor": a^b}[ALU[kind]]
    elif kind in RW_SHIFTS:
        if type(count) is not int or not 0 <= count < width:
            return False
        source = {"shift_left_immediate": a << count, "shift_right_logical_immediate": z3.LShR(a, count),
                  "shift_right_arithmetic_immediate": a >> count}[kind]
        n = count & (width - 1)
        target = {"shl": a << n, "shr": z3.LShR(a, n), "sar": a >> n}[RW_SHIFTS[kind]]
    elif kind in RW_COMPARE:
        source = {"signed_less": a < b, "unsigned_less": z3.ULT(a, b), "signed_less_equal": a <= b,
                  "unsigned_less_equal": z3.ULE(a, b), "equal": a == b, "not_equal": a != b}[kind]
        diff = a - b
        overflow = z3.And((a < 0) != (b < 0), (diff < 0) != (a < 0))
        less = (diff < 0) != overflow
        carry = z3.Extract(width, width, z3.ZeroExt(1, a) - z3.ZeroExt(1, b)) == 1
        target = {"l": less, "le": z3.Or(less, diff == 0), "b": carry, "be": z3.Or(carry, diff == 0),
                  "e": diff == 0, "ne": diff != 0}[RW_COMPARE[kind]]
    elif kind == "unsigned_mul":
        source = a * b
        target = z3.Extract(width - 1, 0, z3.SignExt(width, a) * z3.SignExt(width, b))
    else:
        return False
    solver = z3.Solver()
    solver.set(timeout=2000)
    solver.add(source != target)
    return solver.check() == z3.unsat


def prove(r):
    from .phase6d_common import reject,finalize,SemanticProofReasonCode as E,PreservationConclusion as C
    s=r.source_model
    expected=derive(s,r.candidate_plan,r.target_environment)
    if not expected.success or expected.constraints!=r.constraints:
        return reject(r,E.PLAN_CONTRACT_MISSING)
    kind = s.value_operation.kind.value
    width = s.xlen
    if kind in RW_KINDS or matched_left(s.value_operation, s) or (kind == "unsigned_mul" and
            s.value_operation.result_operand_index not in s.value_operation.input_operand_indexes):
        proven = scalar_lemma(kind, width, s.value_operation.immediate_value)
    elif kind in {"copy", "no_effect", "unsigned_mul"}:
        # MOV copies the entire carrier; NOP leaves it untouched. Signed
        # IMUL and unsigned multiplication have identical low carrier bits.
        proven = width in {32, 64}
    elif kind == "integer_literal":
        # The bound literal maps directly to the width-matched MOV immediate.
        proven = 0 <= s.value_operation.immediate_value < (1 << width)
    elif kind in division_target.KINDS:
        proven = division_target.lemma(kind)
    elif kind in WORD_OPERATIONS:
        proven = word_binary_lemma(kind)
    elif kind == "mixed_multiply_high":
        proven = mixed_bitvector_lemma(width)
    else:
        proven = bitvector_lemma(width, kind == "signed_multiply_high")
    if not proven:return reject(r,E.REQUIREMENT_UNPROVEN)
    return finalize(r,(C.ARCHITECTURE_EQUIVALENT,C.SHELL_PRESERVED))


def recipe(approved):
    from .phase6f_renderer import RendererContractKind,GnuInlineAsmRecipe
    c=approved.constraints.x86_gnu_inline_asm_contract
    if c is None or c.value_operation_kind is None:return None
    kind = c.value_operation_kind.value
    contract = SCALAR if kind in RW_KINDS or kind in MATCHED else CONTRACT_BY_OPERATION.get(kind)
    immediate = c.immediate_value
    clobbers = register_clobbers(kind, immediate)
    if (contract is None or approved.plan.metadata.get('renderer_semantic_contract_id') != contract
            or c.implicit_clobbers!=clobbers
            or c.cc_clobber != approved.constraints.preserve_cc_clobber
            or (kind not in {"copy", "no_effect"} and not c.cc_clobber)):return None
    outputs = [o for o in c.operands if o.role.value in {'output', 'read_write'}]
    inputs = [o for o in c.operands if o.role.value in {'input', 'read_write'} and not o.immediate]
    immediate_slots = tuple(o.source_operand_index for o in c.operands if o.immediate)
    if immediate_slots and (len(immediate_slots) != 1 or immediate is None or kind not in WORD_OPERATIONS):
        return None
    if kind == "no_effect":
        if outputs or inputs or immediate_slots or immediate is not None or not c.volatile:
            return None
        return RendererContractKind.GNU_INLINE_ASM, GnuInlineAsmRecipe("nop", (), ())
    input_count = 0 if kind == "integer_literal" else (1 if kind == "copy" or immediate is not None else 2)
    if len(outputs) != 1 or len(inputs) != input_count:return None
    # Bind the semantic input order explicitly; source slots need not be read
    # in numerical order in canonical p-code.
    order=approved.plan.metadata.get('semantic_input_indexes')
    if (not isinstance(order, tuple) or len(order) != input_count
            or set(order) != {o.source_operand_index for o in inputs}):
        return None
    output_index = outputs[0].source_operand_index
    emitted_inputs = tuple(index for index in order if index != output_index)
    slot_by_index = {index: slot for slot, index in enumerate((output_index, *emitted_inputs))}
    input_slots = tuple(slot_by_index[index] for index in order)
    if immediate is not None and kind not in WORD_OPERATIONS and kind != "integer_literal" and kind not in RW_SHIFTS:
        return None
    width=outputs[0].width_bits
    multiply = 'imul' if kind == 'signed_multiply_high' else 'mul'
    if kind in MATCHED and any(o.tied_to_source_operand_index is not None for o in c.operands):
        if (width not in (32, 64) or output_index != 0 or order != (1, 2)
                or immediate is not None or outputs[0].role.value != "output"
                or tuple(o.source_operand_index for o in c.operands) != (0, 1, 2)
                or tuple(o.tied_to_source_operand_index for o in c.operands) != (None, 0, None)
                or any(o.early_clobber for o in c.operands)):
            return None
        suffix, dst, rhs, count = ("q", "%0", "%2", "%%rcx") if width == 64 else ("l", "%k0", "%k2", "%%ecx")
        # Input 1 is matched to output 0 by the GNU constraint, even when
        # the two-address instruction only spells the destination.
        if kind in VARIABLE:
            text = f"mov{suffix} {rhs}, {count}\n{VARIABLE[kind]}{suffix} %%cl, {dst}"
        elif kind in RW_COMPARE:
            text = f"cmp{suffix} {rhs}, {dst}\nset{RW_COMPARE[kind]} %b0\nmovzb{suffix} %b0, {dst}"
        else:
            text = f"{ALU[kind]}{suffix} {rhs}, {dst}"
    elif kind in RW_KINDS:
        if width not in (32, 64) or outputs[0].role.value != "read_write":
            return None
        suffix, dst, rhs = ("q", "%0", "%1") if width == 64 else ("l", "%k0", "%k1")
        if kind in RW_SHIFTS:
            if input_slots != (0,) or type(immediate) is not int or not 0 <= immediate < width:
                return None
            text = f"{RW_SHIFTS[kind]}{suffix} ${immediate}, {dst}"
        else:
            if input_slots != (0, 1):
                return None
            text = f"cmp{suffix} {rhs}, {dst}\nset{RW_COMPARE[kind]} %b0\nmovzb{suffix} %b0, {dst}"
    elif kind in {"copy", "unsigned_mul"}:
        if width not in {32, 64} or immediate is not None:
            return None
        suffix = "q" if width == 64 else "l"
        view = "" if width == 64 else "k"
        if kind == "copy":
            text = f"mov{suffix} %{view}{input_slots[0]}, %{view}0"
        elif input_slots == (1, 2):
            if not outputs[0].early_clobber:
                return None
            text = f"mov{suffix} %{view}1, %{view}0\nimul{suffix} %{view}2, %{view}0"
        else:
            left, right = input_slots
            if left != 0 or right == 0:
                return None
            text = f"imul{suffix} %{view}{right}, %{view}0"
    elif kind == "integer_literal":
        if width not in (32, 64) or type(immediate) is not int or not 0 <= immediate < (1 << width):
            return None
        target = "movabsq" if width == 64 else "movl"
        output = "%0" if width == 64 else "%k0"
        text = f"{target} ${immediate:#x}, {output}"
    elif kind in division_target.KINDS:
        if width != 64:
            return None
        text = division_target.asm(kind, *input_slots)
    elif kind in WORD_OPERATIONS:
        if width != 64:
            return None
        instructions = [f'movl %k{input_slots[0]}, %%eax']
        operand = f'%k{input_slots[1]}' if immediate is None else None
        if immediate is not None:
            if not valid_word_immediate(kind, immediate):
                return None
            operand = f'${immediate}'
        elif kind in WORD_SHIFTS:
            instructions.append(f'movl %k{input_slots[1]}, %%ecx')
            operand = '%%cl'
        instructions.extend((f'{WORD_OPERATIONS[kind]} {operand}, %%eax', 'movslq %%eax, %0'))
        text = '\n'.join(instructions)
    elif kind == 'mixed_multiply_high':
        if width not in (32, 64):
            return None
        suffix, left, right, output, accumulator, high, scratch = (
            ('q', f'%{input_slots[0]}', f'%{input_slots[1]}', '%0', '%%rax', '%%rdx', '%%rcx') if width == 64
            else ('l', f'%k{input_slots[0]}', f'%k{input_slots[1]}', '%k0', '%%eax', '%%edx', '%%ecx')
        )
        text = '\n'.join((
            f'mov{suffix} {left}, {accumulator}',
            f'sar{suffix} ${width - 1}, {accumulator}',
            f'and{suffix} {right}, {accumulator}',
            f'neg{suffix} {accumulator}',
            f'mov{suffix} {accumulator}, {scratch}',
            f'mov{suffix} {left}, {accumulator}',
            f'mul{suffix} {right}',
            f'add{suffix} {scratch}, {high}',
            f'mov{suffix} {high}, {output}',
        ))
    elif width==64:text=f'movq %{input_slots[0]}, %%rax\n{multiply}q %{input_slots[1]}\nmovq %%rdx, %0'
    elif width==32:text=f'movl %k{input_slots[0]}, %%eax\n{multiply}l %k{input_slots[1]}\nmovl %%edx, %k0'
    else:return None
    return RendererContractKind.GNU_INLINE_ASM,GnuInlineAsmRecipe(text,
        (output_index,),emitted_inputs + immediate_slots,register_clobbers=clobbers)
