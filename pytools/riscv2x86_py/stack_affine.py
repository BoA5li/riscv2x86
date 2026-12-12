"""Shared p-code transfer for affine stack addresses and local literals."""

from .pcode_ir import VarKind


def local_literal(var, literals):
    if var.kind is VarKind.CONST and type(var.offset) is int and var.size > 0:
        modulus = 1 << (var.size * 8)
        bits = var.offset % modulus
        return bits - modulus if bits >= modulus // 2 else bits
    if var.kind is VarKind.UNIQUE:
        return literals.get(var)
    return None


def affine_inputs(op, affine, literals):
    """Identify the pointer operand and signed displacement of an affine op."""
    if op.output is None:
        return None
    code = op.opcode.upper()
    inputs = op.inputs
    if len(inputs) == 1 and code == "COPY" and inputs[0].size == op.output.size:
        base = affine(inputs[0])
        return None if base is None else (0, base, 0)
    if (len(inputs) != 2 or code not in {"INT_ADD", "INT_SUB"}
            or any(var.size != op.output.size for var in inputs)):
        return None
    for index in ((0, 1) if code == "INT_ADD" else (0,)):
        base = affine(inputs[index])
        displacement = local_literal(inputs[1 - index], literals)
        if base is not None and displacement is not None:
            return index, base, displacement if code == "INT_ADD" else -displacement
    return None


def update_literals(op, literals):
    """Track only width-preserving copies into instruction-local temporaries."""
    output = op.output
    if output is None or output.kind is not VarKind.UNIQUE:
        return
    value = None
    if (op.opcode.upper() == "COPY" and len(op.inputs) == 1
            and op.inputs[0].size == output.size):
        value = local_literal(op.inputs[0], literals)
    if value is None:
        literals.pop(output, None)
    else:
        literals[output] = value


def word_load_extension(ops, index):
    """Return the explicit, instruction-local XLEN extension of a word load."""
    load = ops[index]
    if (load.opcode != "LOAD" or load.output is None or load.output.size != 4
            or load.output.kind is not VarKind.UNIQUE or index + 1 >= len(ops)):
        return None
    extend = ops[index + 1]
    if (extend.addr != load.addr or extend.opcode not in {"INT_SEXT", "INT_ZEXT"}
            or tuple(extend.inputs) != (load.output,) or extend.output is None
            or extend.output.kind is not VarKind.REG or extend.output.size != 8):
        return None
    return extend.output, extend.opcode == "INT_SEXT"



def closed_scalar_frame(blocks, frame, operands, xlen):
    """Check that a single private store/load accounts for all effects."""
    from .source_model import SourceOperandAccess, canonicalize_riscv_register_name

    if (xlen != 64 or len(blocks) != 1 or blocks[0].successors
            or frame is None or not frame.virtual_private_frame_eligible):
        return False
    private = frame.virtual_private_frame
    if (private is None or len(private.accesses) != 2
            or not 0 < private.frame_size_bytes <= 2048
            or private.frame_size_bytes % 16):
        return False
    store, load = private.accesses
    if (store.access.value != "store" or load.access.value != "load"
            or store.width_bits not in (32, 64) or load.width_bits != store.width_bits
            or type(load.signed_load) is not bool
            or load.source_offset_bytes != store.source_offset_bytes
            or store.source_offset_bytes % (store.width_bits // 8)
            or not load.definitely_initialized_before_read):
        return False

    bindings = {item.source_operand_index: item for item in operands.operands}
    if set(bindings) != {store.value_operand_index, load.value_operand_index}:
        return False
    source, result = bindings[store.value_operand_index], bindings[load.value_operand_index]
    if (source.access is not SourceOperandAccess.INPUT or result.access is not SourceOperandAccess.OUTPUT
            or not source.compiler_integer_type_complete or not result.compiler_integer_type_complete
            or source.width_bits != 64 or result.width_bits != 64
            or not source.compiler_expression_evaluation_complete or source.expression is None
            or not source.expression.is_side_effect_free or result.lvalue is None
            or not result.lvalue.is_modifiable):
        return False

    block = blocks[0]
    store_op = block.ops[store.source_operation_index]
    load_op = block.ops[load.source_operation_index]
    if (len(store_op.inputs) != 3 or len(load_op.inputs) != 2
            or store_op.inputs[0].kind is not VarKind.CONST
            or store_op.inputs[0] != load_op.inputs[0]):
        return False
    extension_index = None
    if load.width_bits == 32:
        extension = word_load_extension(block.ops, load.source_operation_index)
        if extension is None or extension[1] != load.signed_load:
            return False
        extension_index = load.source_operation_index + 1
    offsets = [item.after_affine_offset for item in frame.adjustments]
    if (len(offsets) != 2 or offsets != [-private.frame_size_bytes, 0]
            or any(canonicalize_riscv_register_name(item.register) != "sp"
                   for item in frame.adjustments)):
        return False
    if not (frame.adjustments[0].operation_index < store.source_operation_index
            < load.source_operation_index < frame.adjustments[1].operation_index):
        return False
    owned = {item.operation_index for item in frame.adjustments}
    owned.update((store.source_operation_index, load.source_operation_index))
    if extension_index is not None:
        owned.add(extension_index)
    owned.update(use.operation_index for use in frame.pointer_uses
                 if use.use_kind.value in {"affine_offset", "copy"} and use.complete
                 and block.ops[use.operation_index].output is not None
                 and block.ops[use.operation_index].output.kind is VarKind.UNIQUE)

    literals = {}
    instruction_address = None
    for index, op in enumerate(block.ops):
        if op.addr != instruction_address:
            literals.clear()
            instruction_address = op.addr
        update_literals(op, literals)
        if index in owned or op.opcode == "IMARK":
            continue
        if op.output is None or op.output not in literals:
            return False
    return True
