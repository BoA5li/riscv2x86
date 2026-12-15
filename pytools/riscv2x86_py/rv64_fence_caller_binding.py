"""Conditional affine stack bindings at selected straight-line RV64 call sites."""
from .program_machine_cfg import _key, _signed, _transfer, _value

PRESERVED = {"sp", *(f"s{i}" for i in range(12))}


def bind_prefix(region, call_sites, parameter_accesses):
    """Use normal-return ABI preservation and require a fresh covering store."""
    wanted = set(call_sites)
    if not wanted or not parameter_accesses:
        return []
    instructions = region["instructions"]
    register_keys = {}
    for row in instructions:
        for op in row["structuredPcode"]:
            for var in [op["output"], *op["inputs"]]:
                if var and var.get("space") == "register" and var.get("size") == 8:
                    register_keys[var.get("registerName")] = _key(var)
    if "sp" not in register_keys:
        return []
    sp = register_keys["sp"]
    preserved_keys = {register_keys[name] for name in PRESERVED & register_keys.keys()}
    state = {sp: (1, 0, 8)}
    stores = []
    crossed_calls = []
    results = []
    for row in instructions:
        pc = row["address"]
        state = {key: value for key, value in state.items() if key[0] != "unique"}
        for op in row["structuredPcode"]:
            code = op["opcode"]
            if code in {"BRANCH", "CBRANCH", "BRANCHIND", "RETURN", "CALLIND", "CALLOTHER"}:
                return results
            if code == "CALL":
                if pc in wanted:
                    bindings = []
                    stack_pointer = state.get(sp)
                    for access in parameter_accesses:
                        register = access["baseRegister"]
                        value = state.get(register_keys.get(register))
                        if (not value or value[0] != 1 or not stack_pointer
                                or stack_pointer[0] != 1):
                            continue
                        offset = _signed(value[1], 64) + access["offsetBytes"]
                        end = offset + access["widthBytes"]
                        covering = [item for item in stores
                                    if item["entryStackOffset"] <= offset
                                    and end <= item["entryStackOffset"] + item["widthBytes"]]
                        if not (_signed(stack_pointer[1], 64) <= offset < end <= 0 and covering):
                            continue
                        bindings.append({
                            "calleeAccessAddress": access["address"], "argumentRegister": register,
                            "callerEntryStackOffset": offset, "widthBytes": access["widthBytes"],
                            "initializationStore": covering[-1],
                        })
                    results.append({
                        "callAddress": pc, "stackBindings": bindings,
                        "status": ("conditional-caller-stack-binding"
                                   if len(bindings) == len(parameter_accesses) else "unresolved"),
                        "priorNormalReturnCalls": list(crossed_calls),
                        "sourceDeclarationProved": False,
                    })
                    if len(results) == len(wanted):
                        return results
                # A prior call may change memory and caller-saved registers.
                # Only ABI-preserved register values survive this conditional replay.
                crossed_calls.append(pc)
                state = {key: value for key, value in state.items() if key in preserved_keys}
                stores.clear()
                continue
            if code == "STORE":
                args = op["inputs"]
                if len(args) != 3 or args[0].get("addressSpace") != "ram":
                    return results
                address = _value(args[1], state)
                width = args[2]["size"]
                if address and address[0] == 1 and 0 < width <= 8:
                    start = _signed(address[1], 64)
                    stores = [item for item in stores if item["entryStackOffset"] + item["widthBytes"] <= start
                              or item["entryStackOffset"] >= start + width]
                    stores.append({"instructionAddress": pc, "entryStackOffset": start, "widthBytes": width})
                else:
                    stores.clear()
            state = _transfer(op, state)
    return results
