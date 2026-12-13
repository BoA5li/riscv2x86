"""Recover total integer division from a closed, instruction-local p-code region."""

from .pcode_ir import VarKind

DIVISION_OPS = {
    "INT_DIV": "unsigned_quotient",
    "INT_SDIV": "signed_quotient",
    "INT_REM": "unsigned_remainder",
    "INT_SREM": "signed_remainder",
}


# funct3[1] selects remainder, funct3[0] selects unsigned arithmetic.
def _direct_division(ops, machine_code, canonicalize):
    if len(machine_code) != 4:
        return None
    encoding = int.from_bytes(machine_code, "little")
    major = encoding & 0x7f
    function = (encoding >> 12) & 7
    if major not in (0x33, 0x3b) or encoding >> 25 != 1 or function < 4:
        return None
    word = major == 0x3b
    if len(ops) != (2 if word else 1):
        return None
    divide, output = ops[0], ops[-1].output
    opcode = ("INT_SDIV", "INT_DIV", "INT_SREM", "INT_REM")[function & 3]
    width = 4 if word else 8
    if (divide.opcode != opcode or divide.output is None or divide.output.size != width
            or len(divide.inputs) != 2 or any(var.size != width for var in divide.inputs)
            or output is None or output.size != 8):
        return None
    if word and (ops[-1].opcode != "INT_SEXT" or tuple(ops[-1].inputs) != (divide.output,)
                 or divide.output.kind is not VarKind.UNIQUE):
        return None
    for var, field in zip((output, *divide.inputs), (7, 15, 20)):
        register = (encoding >> field) & 31
        if (register == 0 or var.kind is not VarKind.REG
                or canonicalize(var.name) != canonicalize(f"x{register}")):
            return None
    return divide, output, word


def build(*, blocks, runtime_status, operands, xlen, machine_code=b""):
    from .source_model import canonicalize_riscv_register_name

    if xlen != 64 or len(blocks) != 1 or not runtime_status.structurally_valid or not operands.complete:
        return None
    block = blocks[0]
    if len(block.instructions) != 1 or block.successors or block.call_targets:
        return None
    insn = block.instructions[0]
    if insn.has_atomic or insn.has_call_or_return_op or insn.barrier_info or insn.has_unknown_barrier:
        return None
    ops = [op for op in insn.ops if op.opcode != "IMARK"]
    parts = [i for i, op in enumerate(ops) if op.opcode == "CBRANCH"]
    if not parts:
        direct = _direct_division(ops, machine_code, canonicalize_riscv_register_name)
        if direct is None or insn.size != 4:
            return None
        divide, output, word = direct
        return _bind(divide, output, word, runtime_status, operands)
    if len(parts) != 1:
        return None
    branch_index = parts[0]
    if not branch_index or len(ops) not in (branch_index + 4, branch_index + 5):
        return None
    check, branch, zero, exit_, divide = ops[branch_index - 1:branch_index + 4]
    name = DIVISION_OPS.get(divide.opcode)
    if name is None or divide.output is None or len(divide.inputs) != 2:
        return None
    width = divide.output.size
    if width not in (4, 8) or any(var.size != width for var in divide.inputs):
        return None
    word = width == 4
    if len(ops) != branch_index + (5 if word else 4):
        return None

    output = ops[-1].output
    if output is None or output.kind is not VarKind.REG or output.size != 8 or zero.output != output:
        return None
    if word:
        extend = ops[-1]
        if (extend.opcode != "INT_SEXT" or extend.inputs != [divide.output]
                or divide.output.kind is not VarKind.UNIQUE):
            return None
    if (check.opcode != "INT_NOTEQUAL" or check.output is None
            or check.output.kind is not VarKind.UNIQUE or check.output.size != 1
            or len(check.inputs) != 2 or check.inputs[0] != divide.inputs[1]
            or check.inputs[1].size != width or check.inputs[1].kind is not VarKind.CONST
            or check.inputs[1].offset != 0):
        return None
    if (branch.output is not None or len(branch.inputs) != 2
            or branch.inputs[0].kind is not VarKind.CONST or branch.inputs[0].offset != 3
            or branch.inputs[1] != check.output):
        return None
    if (exit_.opcode != "BRANCH" or exit_.output is not None or len(exit_.inputs) != 1
            or exit_.inputs[0].kind is not VarKind.MEM or exit_.inputs[0].space != "ram"
            or exit_.inputs[0].offset != insn.addr + insn.size):
        return None
    if zero.opcode != "COPY" or len(zero.inputs) != 1 or zero.inputs[0].size != 8:
        return None

    # Only local aliases and the two possible zero-result computations may
    # precede the guard. Track all definitions so an extra operation cannot
    # be mistaken for this value-only region.
    definitions = {}
    for op in ops[:branch_index - 1]:
        if (op.output is None or op.output.kind is not VarKind.UNIQUE
                or op.output in definitions or len(op.inputs) != 1):
            return None
        definitions[op.output] = op
    if check.output in definitions or (word and divide.output in definitions):
        return None
    return _bind(divide, output, word, runtime_status, operands, definitions, zero)


def _bind(divide, output, word, runtime_status, operands, definitions=None, zero=None):
    from .source_model import (
        SourceOperandAccess, SourceValueOperationKind, SourceValueOperationModel,
        canonicalize_riscv_register_name,
    )

    definitions = {} if definitions is None else definitions
    used = set()
    width = 4 if word else 8
    name = DIVISION_OPS[divide.opcode]

    def resolve(var, opcode):
        op = definitions.get(var)
        if op is None or op.opcode != opcode:
            return None
        used.add(var)
        return op.inputs[0]

    registers = {canonicalize_riscv_register_name(key): value
                 for key, value in runtime_status.rv_to_operand_index.items()}

    def slot(var):
        if var is not None and var.kind is VarKind.REG:
            return registers.get(canonicalize_riscv_register_name(var.name))
        return None

    read_alias = {item.tied_to_source_operand_index: item.source_operand_index
                  for item in operands.operands if item.tied_to_source_operand_index is not None}

    def input_slot(var):
        index = slot(var)
        return read_alias.get(index, index)

    inputs = []
    for var in divide.inputs:
        if var.kind is VarKind.UNIQUE:
            var = resolve(var, "COPY")
        if var is None or var.size != width or input_slot(var) is None:
            return None
        inputs.append(input_slot(var))

    if zero is not None:
        zero_value = zero.inputs[0]
        if name.endswith("quotient"):
            if zero_value.kind is VarKind.UNIQUE:
                origin = resolve(zero_value, "INT_NEGATE")
                if origin is None or origin.size != 8 or origin.kind is not VarKind.CONST or origin.offset != 0:
                    return None
            elif zero_value.kind is not VarKind.CONST or zero_value.offset % (1 << 64) != (1 << 64) - 1:
                return None
        elif word:
            if resolve(zero_value, "INT_SEXT") != divide.inputs[0]:
                return None
        elif input_slot(zero_value) != inputs[0]:
            return None

    result = slot(output)
    roles = {op.source_operand_index: op.access for op in operands.operands if op.width_bits == 64}
    expected = dict.fromkeys(inputs, SourceOperandAccess.INPUT)
    expected[result] = (SourceOperandAccess.READ_WRITE if result in inputs
                        else SourceOperandAccess.OUTPUT)
    if (used != definitions.keys() or result is None or len(set(inputs)) != 2
            or roles != expected or len(operands.operands) != len(expected)):
        return None
    kind = SourceValueOperationKind(("word_" if word else "") + name)
    return SourceValueOperationModel(kind, tuple(inputs), result, True)
