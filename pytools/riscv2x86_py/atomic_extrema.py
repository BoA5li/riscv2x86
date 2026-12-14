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
    if len(body) < 5:
        return False
    compare, branch, store = body[-3:]
    relation = EXTREMA_RELATIONS[atomic_semantics.operation_kind]
    comparison_opcode = "INT_SLESSEQUAL" if relation.startswith("signed_") else "INT_LESSEQUAL"
    width = atomic_semantics.width_bits // 8
    register_width = atomic_semantics.register_width_bits // 8
    if width not in {4, 8} or register_width not in {4, 8} or width > register_width:
        return False

    # Resolve temporary copies in execution order. Register views may be
    # narrower than XLEN, but may only refer to the original source value.
    values = {}
    load = None
    result_written = False
    discard = atomic_semantics.result_binding is None

    def read(var):
        if var.kind is VarKind.UNIQUE:
            return values.get(var)
        if var.kind is VarKind.REG and not (
                result_written and var.name == atomic_semantics.result_binding):
            return ("register", var.name)
        return None

    address = ("register", atomic_semantics.address_binding)
    incoming = ("register", atomic_semantics.input_value_binding)
    for op in body[:-3]:
        out = op.output
        if out is not None and out.kind is VarKind.UNIQUE and any(
                old != out and old.space == out.space and old.offset < out.offset + out.size
                and out.offset < old.offset + old.size for old in values):
            return False
        if op.opcode == "LOAD":
            if (load is not None or out is None or out.kind is not VarKind.UNIQUE
                    or out.size != width or len(op.inputs) != 2
                    or op.inputs[0].kind is not VarKind.CONST
                    or op.inputs[1].size != register_width or read(op.inputs[1]) != address):
                return False
            load = op
            values[out] = ("old",)
            continue
        if out is None or len(op.inputs) != 1:
            return False
        source = op.inputs[0]
        token = read(source)
        if op.opcode == "COPY" and source.size == out.size and out.kind is VarKind.UNIQUE:
            if token in (address, incoming, ("old",)) and values.get(out) != ("discard_zero",):
                values[out] = token
                continue
            if discard and source.kind is VarKind.CONST and source.offset == 0:
                values[out] = ("discard_zero",)
                continue
        expected_projection = "COPY" if width == register_width else "INT_SEXT"
        output_matches = (
            (out.kind is VarKind.CONST and out.offset == 0
             or out.kind is VarKind.REG and out.name in {"zero", "x0"}
             or out.kind is VarKind.UNIQUE and values.get(out) == ("discard_zero",))
            if discard else out.kind is VarKind.REG and out.name == atomic_semantics.result_binding
        )
        if (result_written or op.opcode != expected_projection or not output_matches
                or token != ("old",) or source.size != width or out.size != register_width):
            return False
        result_written = True

    if load is None or not result_written:
        return False
    order = (("old",), incoming) if relation.endswith("_min") else (incoming, ("old",))
    if (compare.opcode != comparison_opcode or compare.output is None
            or compare.output.kind is not VarKind.UNIQUE or compare.output.size != 1
            or len(compare.inputs) != 2 or any(var.size != width for var in compare.inputs)
            or tuple(map(read, compare.inputs)) != order
            or branch.opcode != "CBRANCH" or branch.output is not None
            or len(branch.inputs) != 2 or branch.inputs[1] != compare.output
            or store.opcode != "STORE" or store.output is not None or len(store.inputs) != 3
            or store.inputs[0] != load.inputs[0] or store.inputs[1].size != register_width
            or read(store.inputs[1]) != address or store.inputs[2].size != width
            or read(store.inputs[2]) != incoming):
        return False
    target = branch.inputs[0]
    return (target.kind is VarKind.MEM and target.space == "ram"
            and target.offset == insn.addr + insn.size)
