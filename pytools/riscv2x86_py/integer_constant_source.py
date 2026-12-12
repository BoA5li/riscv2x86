"""Closed literal GPR definitions from canonical p-code."""

from .pcode_ir import VarKind


def build(*, blocks, operation, operands, runtime_status, runtime_facts, xlen):
    from .source_model import (
        SourceOperandAccess, SourceOperationKind, SourceValueOperationKind,
        SourceValueOperationModel, canonicalize_riscv_register_name,
    )

    if (getattr(runtime_facts, "text_relocations_absent", None) is not True
            or xlen not in (32, 64) or len(blocks) != 1
            or len(blocks[0].instructions) != 1
            or operation.kind is not SourceOperationKind.REGISTER_ONLY
            or operation.may_trap is not False or not operands.complete
            or not runtime_status.structurally_valid or len(operands.operands) != 1):
        return None
    output = operands.operands[0]
    if output.access is not SourceOperandAccess.OUTPUT or output.width_bits != xlen:
        return None
    steps = [op for op in blocks[0].instructions[0].ops if op.opcode != "IMARK"]
    if not steps:
        return None
    result = steps[-1].output
    if (result is None or result.kind is not VarKind.REG or result.size * 8 != xlen
            or runtime_status.rv_to_operand_index.get(canonicalize_riscv_register_name(result.name))
            != output.source_operand_index):
        return None

    values = {}
    used = set()
    for index, op in enumerate(steps):
        out = op.output
        if (out is None or (index != len(steps) - 1 and out.kind is not VarKind.UNIQUE)
                or out.size * 8 != xlen or out in values):
            return None
        args = []
        for var in op.inputs:
            if var.kind is VarKind.CONST and type(var.offset) is int:
                args.append(var.offset % (1 << (var.size * 8)))
            elif var in values:
                args.append(values[var])
                used.add(var)
            else:
                return None
        if op.opcode == "COPY" and len(args) == 1 and op.inputs[0].size == out.size:
            value = args[0]
        elif (op.opcode == "INT_LEFT" and len(args) == 2
              and op.inputs[0].size == out.size and 0 <= args[1] < xlen):
            value = args[0] << args[1]
        elif op.opcode == "INT_OR" and len(args) == 2 and all(v.size == out.size for v in op.inputs):
            value = args[0] | args[1]
        else:
            # A PC-relative address can appear as an addition of two
            # constants in the lifted IR. This literal contract accepts no
            # address addition or other machine-location-dependent expression.
            return None
        values[out] = value % (1 << xlen)
    if used != values.keys() - {result}:
        return None
    return SourceValueOperationModel(SourceValueOperationKind.INTEGER_LITERAL, (),
                                     output.source_operand_index, True,
                                     immediate_value=values[result])
