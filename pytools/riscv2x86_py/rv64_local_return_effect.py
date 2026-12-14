"""Bounded p-code replay of a memory-free, constant-register local call."""
from .program_machine_transfers import executable_window


def _instruction(raw, pc, context):
    import pypcode

    window = executable_window(raw, pc)
    if window is None:
        return None
    try:
        mark, *ops = context.translate(window, base_address=pc, max_instructions=1).ops
    except (ValueError, pypcode.BadDataError, pypcode.UnimplError, pypcode.LowlevelError):
        return None
    if (mark.opcode.name != "IMARK" or len(mark.inputs) != 1
            or mark.inputs[0].space.name != "ram" or mark.inputs[0].offset != pc
            or mark.inputs[0].size not in (2, 4) or mark.inputs[0].size > len(window)):
        return None
    size = mark.inputs[0].size
    return {"address": pc, "bytes": window[:size].hex(), "size": size}, ops


def derive(raw, context, call_address, target_address):
    """Return only effects proved by a bounded direct-call/return replay."""
    from operator import add, lshift, sub

    decoded = _instruction(raw, call_address, context)
    if decoded is None:
        return None
    call, ops = decoded
    continuation = call_address + call["size"]
    if len(ops) != 2:
        return None
    save, transfer = ops
    if (save.opcode.name != "COPY" or save.output is None
            or save.output.space.name != "register" or save.output.getRegisterName() != "ra"
            or save.output.size != 8 or len(save.inputs) != 1
            or save.inputs[0].space.name != "const" or save.inputs[0].offset != continuation
            or transfer.opcode.name != "CALL" or len(transfer.inputs) != 1
            or transfer.inputs[0].space.name != "ram" or transfer.inputs[0].offset != target_address
            or executable_window(raw, continuation) is None):
        return None

    registers = {"ra": continuation}
    instructions = []
    pc = target_address
    mask = (1 << 64) - 1
    arithmetic = {"INT_ADD": add, "INT_SUB": sub, "INT_LEFT": lshift}
    for _ in range(8):
        if pc in {call_address, continuation}:
            return None
        decoded = _instruction(raw, pc, context)
        if decoded is None:
            return None
        instruction, ops = decoded
        instructions.append(instruction)
        temporaries = {}

        def read(v):
            if v.space.name == "const" and 0 < v.size <= 8:
                return v.offset & ((1 << (8 * v.size)) - 1)
            if v.size != 8:
                return None
            if v.space.name == "unique":
                return temporaries.get(v.offset)
            if v.space.name == "register":
                return registers.get(v.getRegisterName())
            return None

        for index, op in enumerate(ops):
            code = op.opcode.name
            values = [read(v) for v in op.inputs]
            if code == "RETURN":
                if (len(ops) != 1 or index != 0 or values != [continuation]
                        or op.inputs[0].space.name != "register"
                        or op.inputs[0].getRegisterName() != "ra"):
                    return None
                return {
                    "disposition": "bounded-local-constant-register-call",
                    "callInstruction": call, "instructions": instructions,
                    "entryAddress": target_address, "returnAddress": continuation,
                    "registerWrites": registers, "accessesMemory": False,
                    "performsExternalTransfer": False,
                }
            out = op.output
            if out is None or out.size != 8 or any(value is None for value in values):
                return None
            if code == "COPY" and len(values) == 1:
                value = values[0]
            elif code in arithmetic and len(values) == 2:
                if code == "INT_LEFT" and values[1] >= 64:
                    return None
                value = arithmetic[code](*values) & mask
            else:
                return None
            if out.space.name == "unique":
                temporaries[out.offset] = value
            elif out.space.name == "register":
                name = out.getRegisterName()
                if not name or name in {"ra", "sp", "zero", "pc"}:
                    return None
                registers[name] = value
            else:
                return None
        pc += instruction["size"]
    return None
