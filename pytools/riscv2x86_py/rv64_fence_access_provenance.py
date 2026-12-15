"""Bounded affine provenance for straight-line RV64 fence subjects."""

MASK = (1 << 64) - 1


def _signed(value):
    return value if value < (1 << 63) else value - (1 << 64)


def _add(left, right):
    if isinstance(left, int) and isinstance(right, int):
        return (left + right) & MASK
    if isinstance(left, int):
        left, right = right, left
    if isinstance(left, tuple) and left[0] != "loaded" and isinstance(right, int):
        return left[0], left[1], left[2] + _signed(right)
    return None


def trace(region, fence, *, return_evidence=None):
    """Track stack spills and entry arguments, leaving object authority open."""
    registers = {f"a{i}": ("entry-argument", f"a{i}", 0) for i in range(8)}
    registers.update(sp=("entry-stack", "sp", 0), ra=("entry-return", "ra", 0))
    stack = {}
    accesses = []
    fence_seen = False
    for row in region["instructions"]:
        pc = row["address"]
        temporary = {}
        ops = row["structuredPcode"]
        if pc == fence:
            if fence_seen or len(ops) != 1 or ops[0]["opcode"] != "CALLOTHER":
                return None
            fence_seen = True
            continue

        def read(var):
            space = var.get("space")
            if space == "const" and 0 < var["size"] <= 8:
                return var["offset"] & ((1 << (8 * var["size"])) - 1)
            if space == "unique":
                return temporary.get((var["offset"], var["size"]))
            if space == "register" and var["size"] == 8:
                return registers.get(var["registerName"])
            return None

        for index, op in enumerate(ops):
            code = op["opcode"]
            inputs = op["inputs"]
            values = [read(var) for var in inputs]
            output = op["output"]
            if code == "RETURN":
                if (not fence_seen or row is not region["instructions"][-1] or len(ops) != 1
                        or registers["sp"] != ("entry-stack", "sp", 0)
                        or values != [("entry-return", "ra", 0)]):
                    return None
                value = registers.get("a0")
                if return_evidence is not None and isinstance(value, tuple) and value[0] == "loaded":
                    _, load_pc, load_index = value
                    load = next(item for item in accesses
                                if item["address"] == load_pc and item["pcodeIndex"] == load_index)
                    if load["address"] > fence and load["widthBytes"] == 8:
                        return_evidence.update(returnAddress=pc, returnRegister="a0",
                                               returnedLoad=load,
                                               scope="straight-line-normal-return")
                return accesses
            if code in {"LOAD", "STORE"}:
                if (len(inputs) != (2 if code == "LOAD" else 3)
                        or inputs[0].get("addressSpace") != "ram"):
                    return None
                address = values[1]
                if not isinstance(address, tuple) or address[0] not in {"entry-stack", "entry-argument"}:
                    return None
                kind, base, offset = address
                width = (output if code == "LOAD" else inputs[2])["size"]
                if not 0 < width <= 8:
                    return None
                if kind == "entry-stack":
                    sp = registers.get("sp")
                    if (not isinstance(sp, tuple) or sp[0] != "entry-stack"
                            or not sp[2] <= offset < offset + width <= 0):
                        return None
                accesses.append({"address": pc, "pcodeIndex": index, "opcode": code,
                                 "baseKind": kind, "baseRegister": base, "offsetBytes": offset,
                                 "widthBytes": width})
                if code == "STORE":
                    if kind != "entry-stack":
                        return None
                    stack = {(start, size): value for (start, size), value in stack.items()
                             if start + size <= offset or offset + width <= start}
                    stack[offset, width] = values[2]
                    continue
                value = stack.get((offset, width)) if kind == "entry-stack" else (
                    ("loaded", pc, index) if width == 8 else None
                )
            elif code == "COPY" and len(values) == 1 and output is not None and inputs[0]["size"] == output["size"]:
                value = values[0]
            elif code == "INT_ADD" and len(values) == 2 and output is not None and all(
                    var["size"] == output["size"] == 8 for var in inputs):
                value = _add(*values)
            else:
                return None
            if output.get("space") == "unique":
                temporary[output["offset"], output["size"]] = value
            elif output.get("space") == "register" and output["size"] == 8 and output.get("registerName") not in {
                None, "", "pc", "zero"
            }:
                registers[output["registerName"]] = value
            else:
                return None
    return None
