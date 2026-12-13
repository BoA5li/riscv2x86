"""Phase-6A wide product projection, derived only from typed canonical IR.

Every semantic definition must belong to the closed result DAG. COPY is
temporal aliasing, not a license to invent a value or ignore a register write.
"""
def build(*, blocks, runtime_status, operands, operation):
    from .pcode_ir import VarKind
    from .source_model import (SourceOperationKind, SourceOperandKind,
        SourceOperandAccess, SourceValueOperationKind, SourceValueOperationModel,
        canonicalize_riscv_register_name)
    if (not operands.complete or not runtime_status.structurally_valid or len(blocks)!=1
            or operation.kind is not SourceOperationKind.REGISTER_ONLY
            or operation.may_trap is not False):return None
    slots={o.source_operand_index:o for o in operands.operands}
    outputs = [i for i, operand in slots.items() if operand.writes]
    immediates = {i: o.compiler_immediate_value for i, o in slots.items()
                  if o.kind is SourceOperandKind.IMMEDIATE}
    input_slots = {i: o for i, o in slots.items() if i not in immediates}
    inputs = [i for i, operand in input_slots.items() if operand.reads
              and operand.access in {SourceOperandAccess.INPUT, SourceOperandAccess.READ_WRITE}]
    widths={o.width_bits for o in input_slots.values()}
    if (len(outputs)!=1 or len(inputs) not in (1, 2) or set(input_slots) != set(outputs + inputs) or len(widths)!=1
            or next(iter(widths)) not in (32,64)
            or any(not o.compiler_integer_type_complete or o.kind is not SourceOperandKind.REGISTER or o.fixed_register_name for o in input_slots.values())):return None
    if len(immediates) > 1 or any(type(value) is not int for value in immediates.values()):
        return None
    width=next(iter(widths));registers={}
    for name,index in runtime_status.rv_to_operand_index.items():
        key=canonicalize_riscv_register_name(name)
        if not key or key in registers or index not in input_slots:return None
        registers[key]=index
    def slot(v):
        return registers.get(canonicalize_riscv_register_name(v.name)) if v.kind is VarKind.REG else None
    read_alias = {operand.tied_to_source_operand_index: index for index, operand in slots.items()
                  if operand.tied_to_source_operand_index is not None}
    def input_slot(v):
        index = slot(v)
        return read_alias.get(index, index)

    values={};definitions={};semantic=set();register_writes=[]
    def read(v):
        if v in values:return values[v]
        i=input_slot(v)
        return ('input',i) if i in inputs and v.size*8==width else None
    if width == 64:
        word = build_word(blocks[0].ops, slot, outputs[0], inputs, input_slot)
        if word is not None:
            if not immediates or word_immediate_matches(
                    word.kind.value, word.immediate_value, next(iter(immediates.values()))):
                return word
    if immediates or len(inputs) != 2:
        return None

    for serial,op in enumerate(blocks[0].ops):
        code=op.opcode.upper()
        if code=='IMARK':continue
        out=op.output;args=op.inputs
        if out is None or out.kind not in (VarKind.REG,VarKind.UNIQUE):return None
        token=('definition',serial)
        if code=='COPY':
            if len(args)!=1 or args[0].size!=out.size:return None
            token=read(args[0])
            if token is None:return None
        elif code in ('INT_ZEXT', 'INT_SEXT'):
            if len(args)!=1 or args[0].size*8!=width or out.size*8!=2*width:return None
            source=read(args[0])
            if source is None or source[0]!='input':return None
            definitions[token]=(code,source);semantic.add(token)
        elif code=='INT_MULT':
            if len(args)!=2 or out.size*8!=2*width or any(v.size!=out.size for v in args):return None
            left,right=map(read,args)
            if left is None or right is None:return None
            definitions[token]=('multiply',left,right);semantic.add(token)
        elif code=='SUBPIECE':
            if (len(args)!=2 or args[0].size*8!=2*width or out.size*8!=width
                    or args[1].kind is not VarKind.CONST or type(args[1].offset) is not int
                    or args[1].offset!=width//8):return None
            source=read(args[0])
            if source is None:return None
            definitions[token]=('high',source);semantic.add(token)
        else:return None
        values[out]=token
        if out.kind is VarKind.REG:
            if slot(out)!=outputs[0] or out.size*8!=width:return None
            register_writes.append(token)
    if len(register_writes)!=1:return None
    result=register_writes[0];high=definitions.get(result)
    if not high or high[0]!='high':return None
    product=definitions.get(high[1])
    if not product or product[0]!='multiply':return None
    a,b=(definitions.get(t) for t in product[1:])
    if not a or not b or any(term[0] not in ("INT_SEXT", "INT_ZEXT") for term in (a, b)):return None
    indexes=(a[1][1],b[1][1])
    if set(indexes)!=set(inputs) or semantic!={result,high[1],*product[1:]}:return None
    if a[0] != b[0]:
        kind = SourceValueOperationKind.MIXED_MULTIPLY_HIGH
        # Canonical order is signed input first, independently of IR order.
        if a[0] == "INT_ZEXT":
            indexes = indexes[::-1]
    elif a[0] == "INT_SEXT":
        kind = SourceValueOperationKind.SIGNED_MULTIPLY_HIGH
    else:
        kind = SourceValueOperationKind.UNSIGNED_MULTIPLY_HIGH
    return SourceValueOperationModel(kind,
        indexes,outputs[0],True)

def word_immediate_matches(kind, decoded_value, compiler_value):
    """Compare the compiler constant to the decoded word operation domain."""
    if type(decoded_value) is not int or type(compiler_value) is not int:
        return False
    if kind == "word_add_sign_extend":
        return (decoded_value - compiler_value) % (1 << 32) == 0
    if kind in {"word_shl_sign_extend", "word_shr_sign_extend", "word_sar_sign_extend"}:
        return decoded_value == compiler_value and 0 <= decoded_value < 32
    return False


def build_word(ops, slot, output, inputs, input_slot):
    """Recognize a closed value graph whose only write sign-extends a word."""
    from .pcode_ir import VarKind
    from .source_model import SourceValueOperationKind as Kind, SourceValueOperationModel

    kinds = {
        "INT_ADD": Kind.WORD_ADD_SIGN_EXTEND,
        "INT_SUB": Kind.WORD_SUB_SIGN_EXTEND,
        "INT_MULT": Kind.WORD_MUL_SIGN_EXTEND,
        "INT_LEFT": Kind.WORD_SHL_SIGN_EXTEND,
        "INT_RIGHT": Kind.WORD_SHR_SIGN_EXTEND,
        "INT_SRIGHT": Kind.WORD_SAR_SIGN_EXTEND,
    }
    shifts = {"INT_LEFT", "INT_RIGHT", "INT_SRIGHT"}
    steps = [op for op in ops if op.opcode.upper() != "IMARK"]
    if len(steps) < 2:
        return None
    extend = steps[-1]
    if (extend.opcode.upper() != "INT_SEXT" or extend.output is None
            or extend.output.size != 8 or slot(extend.output) != output
            or len(extend.inputs) != 1 or extend.inputs[0].size != 4):
        return None

    values = {}
    def read(var):
        if var.kind is VarKind.UNIQUE:
            return values.get(var)
        if var.kind is VarKind.CONST and type(var.offset) is int:
            return ("constant", var.offset % (1 << (var.size * 8)))
        index = input_slot(var)
        if index in inputs:
            return ("operand", index)
        return None

    for index, op in enumerate(steps[:-1]):
        if op.output is None or op.output.kind is not VarKind.UNIQUE:
            return None
        args = tuple(read(var) for var in op.inputs)
        if any(arg is None for arg in args):
            return None
        values[op.output] = (op.opcode.upper(), op.output.size, tuple(
            (var.size, arg) for var, arg in zip(op.inputs, args)
        ), index)

    visited = set()
    def unwrap(node):
        while node is not None and node[0] == "COPY":
            _, size, args, index = node
            if len(args) != 1 or args[0][0] != size:
                return None
            visited.add(index)
            node = args[0][1]
        return node

    result = unwrap(read(extend.inputs[0]))
    if result is None or len(result) != 4:
        return None
    code, size, args, index = result
    visited.add(index)
    truncated = code == "SUBPIECE"
    if truncated:
        if (size != 4 or len(args) != 2 or args[0][0] != 8
                or unwrap(args[1][1]) != ("constant", 0)):
            return None
        result = unwrap(args[0][1])
        if result is None or len(result) != 4:
            return None
        code, size, args, index = result
        visited.add(index)
    if code not in kinds or len(args) != 2 or size != (8 if truncated else 4):
        return None
    if args[0][0] != size or (code not in shifts and args[1][0] != size):
        return None
    left, right = (unwrap(arg) for _, arg in args)
    if left is None or right is None or left[0] != "operand":
        return None
    mask = immediate = None
    indexes = (left[1],)
    if code in shifts and right[0] == "INT_AND":
        _, count_size, mask_args, mask_index = right
        if len(mask_args) != 2 or any(width != count_size for width, _ in mask_args):
            return None
        count, bound = (unwrap(arg) for _, arg in mask_args)
        if bound is not None and bound[0] == "operand":
            count, bound = bound, count
        if count is None or count[0] != "operand" or bound != ("constant", 31):
            return None
        indexes += (count[1],)
        mask = 31
        visited.add(mask_index)
    elif right[0] == "constant":
        immediate = right[1]
        if code in shifts:
            if truncated or not 0 <= immediate <= 31:
                return None
        elif code == "INT_ADD":
            immediate = (immediate + (1 << 31)) % (1 << 32) - (1 << 31)
        else:
            return None
    elif right[0] == "operand" and code not in shifts:
        indexes += (right[1],)
    else:
        return None
    if (truncated and (code != "INT_ADD" or immediate is None)
            or len(indexes) != len(inputs) or set(indexes) != set(inputs)
            or visited != set(range(len(steps) - 1))):
        return None
    return SourceValueOperationModel(kinds[code], indexes, output, True,
                                     immediate_value=immediate, shift_count_mask=mask)
