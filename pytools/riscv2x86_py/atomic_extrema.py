"""Typed extrema operations and the target's atomic retry recipe."""

EXTREMA_ENCODINGS = {
    0x10: "fetch_min",
    0x14: "fetch_max",
    0x18: "fetch_minu",
    0x1C: "fetch_maxu",
}
EXTREMA_RELATIONS = {
    "fetch_min": "signed_min",
    "fetch_max": "signed_max",
    "fetch_minu": "unsigned_min",
    "fetch_maxu": "unsigned_max",
}
EXTREMA_CONTRACTS = {
    operation: f"c.builtin.atomic-{operation.replace('_', '-')}.u32-u64.v2"
    for operation in EXTREMA_RELATIONS
}
COMPARE_EXCHANGE = "__atomic_compare_exchange_n"


def render_retry(contract, object_expression, input_expression, output_expression, order):
    """Render one successful RMW, retrying with the old value returned on failure."""
    width = contract.width_bits
    relation = contract.arithmetic_relation
    if width not in (32, 64) or relation not in EXTREMA_RELATIONS.values():
        return None
    prefix = "__rv2x86_extremum"
    names = (object_expression, input_expression, output_expression or "")
    while any(prefix in expression for expression in names):
        prefix += "_"
    obj, value, old, next_ = (f"{prefix}_{suffix}" for suffix in ("obj", "value", "old", "next"))
    unsigned = f"__UINT{width}_TYPE__"

    def key(name):
        # Flipping the sign bit maps two's-complement signed order to
        # unsigned order without a C signed conversion or overflow.
        unsigned_name = f"(({unsigned}){name})"
        if relation.startswith("signed_"):
            return f"({unsigned_name} ^ ({unsigned}){1 << (width - 1)}ULL)"
        return unsigned_name

    compare = "<" if relation.endswith("_min") else ">"
    result = old
    if contract.result_projection == "sign_extend_32_to_64":
        result = f"(((__UINT64_TYPE__)(__UINT32_TYPE__){old} ^ 0x80000000ULL) - 0x80000000ULL)"
    output = f"({output_expression}) = {result}; " if output_expression is not None else ""
    return (
        f"{{ __atomic_signal_fence(__ATOMIC_SEQ_CST); "
        f"__typeof__(({object_expression}) + 0) {obj} = ({object_expression}); "
        f"__typeof__(*{obj}) {value} = (__typeof__(*{obj}))({input_expression}); "
        f"__typeof__(*{obj}) {old} = __atomic_load_n({obj}, __ATOMIC_RELAXED); "
        f"__typeof__(*{obj}) {next_}; "
        f"do {{ {next_} = {key(value)} {compare} {key(old)} ? {value} : {old}; }} "
        f"while (!{COMPARE_EXCHANGE}({obj}, &{old}, {next_}, 0, {order}, __ATOMIC_RELAXED)); "
        f"{output}__atomic_signal_fence(__ATOMIC_SEQ_CST); }}"
    )


def extrema_result(operation, old, value, width):
    """Expected scalar memory value for independent execution observation."""
    relation = EXTREMA_RELATIONS[operation]
    mask = (1 << width) - 1
    sign_bit = 1 << (width - 1)
    old, value = old & mask, value & mask
    if relation.startswith("signed_"):
        def key(bits):
            return bits - (1 << width) if bits & sign_bit else bits
    else:
        def key(bits):
            return bits
    choose = min if relation.endswith("_min") else max
    return choose(old, value, key=key)


def has_closed_lifter_branch(blocks, atomic_semantics):
    """Exclude the lifter's conditional-store branch from machine CFG effects."""
    from .pcode_ir import VarKind

    if atomic_semantics is None or atomic_semantics.operation_kind not in EXTREMA_RELATIONS:
        return False
    if len(blocks) != 1 or len(blocks[0].instructions) != 1 or blocks[0].successors:
        return False
    insn = blocks[0].instructions[0]
    if (insn.atomic_operation != atomic_semantics or not atomic_semantics.complete
            or insn.has_call_or_return_op or insn.has_unknown_barrier or insn.barrier_info):
        return False
    body = [op for op in insn.ops if op.opcode != "IMARK"]
    ops = [op.opcode for op in body]
    discard = atomic_semantics.result_binding is None
    prefix = ["COPY", "COPY", "LOAD"]
    projection = ["COPY" if atomic_semantics.width_bits == atomic_semantics.register_width_bits else "INT_SEXT"]
    if discard:
        prefix.insert(0, "COPY")
        if len(body) <= 4:
            return False
        initial = body[0]
        if (initial.output is None or initial.output.kind is not VarKind.UNIQUE
                or len(initial.inputs) != 1 or initial.inputs[0].kind is not VarKind.CONST
                or initial.inputs[0].offset != 0 or body[4].output != initial.output):
            return False
    relation = EXTREMA_RELATIONS[atomic_semantics.operation_kind]
    compare = "INT_SLESSEQUAL" if relation.startswith("signed") else "INT_LESSEQUAL"
    if ops != [*prefix, *projection, compare, "CBRANCH", "STORE"]:
        return False
    branch = next(op for op in insn.ops if op.opcode == "CBRANCH")
    if branch.output is not None or len(branch.inputs) != 2:
        return False
    target = branch.inputs[0]
    return (target.kind is VarKind.MEM and target.space == "ram"
            and target.offset == insn.addr + insn.size)
