"""File-backed ELF callback slots and conditional first-call evidence."""
import struct

from .program_machine_transfers import executable_window
from .rv64_local_return_effect import _instruction

ARRAYS = {"preinit": (16, 32, 33), "init": (14, 25, 27), "fini": (15, 26, 28)}
MASK = (1 << 64) - 1


def inventory(raw, elf):
    """Bound file slots to dynamic metadata, keeping runtime values unproved."""
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    stride, count = struct.unpack_from("<HH", raw, 58)
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + n * stride)
                for n in range(count)]
    tags = {}
    relevant = {tag for _, address, size in ARRAYS.values() for tag in (address, size)}
    for section in sections:
        if section[1] != 6:
            continue
        for offset in range(section[4], section[4] + section[5], 16):
            tag, value = struct.unpack_from("<qQ", raw, offset)
            if tag == 0:
                break
            if tag in relevant:
                if tag in tags:
                    raise ValueError("duplicate dynamic callback tag")
                tags[tag] = value

    result = {}
    for role, (kind, address_tag, size_tag) in ARRAYS.items():
        matches = [section for section in sections if section[1] == kind and section[2] & 2]
        if not matches and address_tag not in tags and size_tag not in tags:
            result[role] = {"status": "absent", "slots": []}
            continue
        if len(matches) != 1:
            result[role] = {"status": "callback-section-ambiguous-or-missing", "slots": []}
            continue
        _, _, _, address, offset, size, *_ = matches[0]
        if (tags.get(address_tag) != address or tags.get(size_tag) != size
                or size % 8 or size > 32768 or offset + size > len(raw)):
            result[role] = {"status": "callback-section-tag-or-range-mismatch", "slots": []}
            continue
        slots = []
        for i in range(0, size, 8):
            slot = address + i
            target = struct.unpack_from("<Q", raw, offset + i)[0]
            relocs = [r for r in elf["relocations"] if slot - 7 <= r["offset"] < slot + 8]
            usable = (elf["elfType"] == 2 and not relocs and target % 2 == 0
                      and executable_window(raw, target) is not None)
            slots.append({"slotAddress": slot, "fileTargetAddress": target,
                          "relocations": relocs, "usableFileTarget": usable,
                          "definedFunctionSymbols": sorted({
                              symbol["name"] for symbol in elf["staticSymbols"] + elf["dynamicSymbols"]
                              if symbol["defined"] and symbol["type"] == 2 and symbol["value"] == target
                          })})
        result[role] = {"status": "file-slots-collected", "address": address,
                        "byteSize": size, "slots": slots}
    return result


def first_indirect_call(raw, context, start, end, slots):
    """Replay a prefix using file slots, assuming stack spills cannot alias them."""
    registers = {"sp": ("stack", 0)}
    pc = start
    trace = []
    reads = []
    stores = []
    for _ in range(64):
        if not start <= pc < end or any(row["address"] == pc for row in trace):
            return None
        decoded = _instruction(raw, pc, context)
        if decoded is None:
            return None
        instruction, ops = decoded
        trace.append(instruction)
        next_pc = pc + instruction["size"]
        if next_pc > end:
            return None
        temporary = {}

        def read(var):
            space = var.space.name
            if space == "const" and 0 < var.size <= 8:
                return var.offset & ((1 << (8 * var.size)) - 1)
            if space == "unique":
                return temporary.get((var.offset, var.size))
            if space == "register" and var.size == 8:
                return registers.get(var.getRegisterName())
            return None

        for index, op in enumerate(ops):
            code = op.opcode.name
            values = [read(var) for var in op.inputs]
            if code == "CALLIND" and len(values) == 1 and index == len(ops) - 1:
                target = values[0]
                if not isinstance(target, tuple) or target[0] != "slot":
                    return None
                return {"status": "conditional-file-slot-target",
                        "instructionAddress": pc, "slotAddress": target[1],
                        "fileTargetAddress": slots[target[1]], "fileSlotReads": reads,
                        "stackStores": stores, "instructions": trace,
                        "runtimeSlotValueProved": False, "callbackEffectsProved": False,
                        "assumptions": ["live-slot-equals-file-value", "stack-spills-disjoint-from-slot"]}
            if code == "CBRANCH" and len(values) == 2 and index == len(ops) - 1:
                if op.inputs[0].space.name != "ram" or values[1] not in (0, 1):
                    return None
                if values[1]:
                    next_pc = op.inputs[0].offset
                continue
            if code == "STORE" and len(values) == 3:
                address = values[1]
                if (op.inputs[0].getSpaceFromConst().name != "ram"
                        or not isinstance(address, tuple) or address[0] != "stack"):
                    return None
                stores.append({"address": pc, "entryStackOffset": address[1],
                               "widthBytes": op.inputs[2].size})
                continue

            out = op.output
            if out is None or not 0 < out.size <= 8:
                return None
            if code == "COPY" and len(values) == 1:
                value = values[0]
            elif code == "LOAD" and len(values) == 2 and out.size == 8:
                if (op.inputs[0].getSpaceFromConst().name != "ram"
                        or not isinstance(values[1], int) or values[1] not in slots):
                    return None
                value = ("slot", values[1])
                reads.append({"address": pc, "slotAddress": values[1]})
            elif code in {"INT_ADD", "INT_SUB", "INT_LEFT", "INT_SRIGHT", "INT_EQUAL"} and len(values) == 2:
                a, b = values
                if code == "INT_ADD" and isinstance(b, tuple) and b[0] == "stack":
                    a, b = b, a
                if (code == "INT_ADD" and isinstance(a, tuple) and a[0] == "stack"
                        and isinstance(b, int)):
                    value = ("stack", a[1] + (b if b < (1 << 63) else b - (1 << 64)))
                elif not isinstance(a, int) or not isinstance(b, int):
                    return None
                elif code == "INT_ADD":
                    value = (a + b) & MASK
                elif code == "INT_SUB":
                    value = (a - b) & MASK
                elif code == "INT_EQUAL":
                    value = int(a == b)
                elif b >= 64:
                    return None
                elif code == "INT_LEFT":
                    value = (a << b) & MASK
                else:
                    value = ((a if a < (1 << 63) else a - (1 << 64)) >> b) & MASK
            else:
                return None
            if out.space.name == "unique":
                temporary[(out.offset, out.size)] = value
            elif out.space.name == "register" and out.size == 8 and out.getRegisterName() not in {"", "zero", "pc"}:
                registers[out.getRegisterName()] = value
            else:
                return None
        pc = next_pc
    return None
