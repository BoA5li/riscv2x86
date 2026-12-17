"""Conditional affine stack bindings at selected straight-line RV64 call sites."""
from .program_machine_cfg import _key, _signed, _transfer, _value

from .rv64_fence_read_flow import ReadFlow

PRESERVED = {"sp", *(f"s{i}" for i in range(12))}
ARGUMENTS = tuple(f"a{i}" for i in range(8))
MASK = (1 << 64) - 1


def _classify(value):
    if not value:
        return {"kind": "unresolved"}
    if value[0] == 1:
        return {"kind": "caller-stack", "entryStackOffset": _signed(value[1], 64)}
    if value[0] == 0:
        return {"kind": "constant", "value": value[1]}
    return {"kind": "unresolved"}


def _transfer_with_constants(op, state):
    result = _transfer(op, state)
    code = op["opcode"]
    output = op["output"]
    if code not in {"INT_OR", "INT_LEFT"} or not output or output["size"] != 8:
        return result
    values = [_value(var, state) for var in op["inputs"]]
    if len(values) != 2 or any(value is None or value[0] != 0 for value in values):
        return result
    left, right = (value[1] for value in values)
    if code == "INT_LEFT" and right >= 64:
        return result
    result[_key(output)] = (0, ((left | right) if code == "INT_OR" else (left << right)) & MASK, 8)
    return result


def bind_prefix(region, call_sites, parameter_accesses, *, audit=None, include_stack_coordinates=False):
    """Use normal-return ABI preservation and require a fresh covering store."""
    wanted = set(call_sites)
    flow = ReadFlow() if audit is not None else None
    if audit is not None:
        audit.update(memory=[], calls=[], stackAddressStores=[], stop=None,
                     readFlowAssumptions=["prior-normal-ABI-returns",
                                          "cross-call-stack-bytes-preserved"])
    if (not wanted or not parameter_accesses) and audit is None:
        return []
    instructions = region["instructions"]
    register_keys = {}
    for row in instructions:
        for op in row["structuredPcode"]:
            for var in [op["output"], *op["inputs"]]:
                if var and var.get("space") == "register" and var.get("size") == 8:
                    register_keys[var.get("registerName")] = _key(var)
    if "sp" not in register_keys:
        if audit is not None:
            audit["stop"] = {"reason": "entry-stack-register-unavailable"}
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
        if flow is not None:
            flow.start_instruction()
        for index, op in enumerate(row["structuredPcode"]):
            code = op["opcode"]
            access = None
            if code in {"BRANCH", "CBRANCH", "BRANCHIND", "RETURN", "CALLIND", "CALLOTHER"}:
                if audit is not None:
                    audit["stop"] = {"instructionAddress": pc, "reason": code,
                                     "inputReadDependencies": [[event for event in flow.dependencies(arg)
                                                                if not event.startswith("return@")]
                                                               for arg in op["inputs"]]}
                return results
            if code == "CALL":
                if audit is not None:
                    target = op["inputs"][0] if len(op["inputs"]) == 1 else {}
                    audit["calls"].append({
                        "instructionAddress": pc,
                        "directTarget": target.get("offset") if target.get("space") == "ram" else None,
                        "argumentReadDependencies": {reg: sorted(event for event in flow.values.get(register_keys.get(reg), ())
                                                                if not event.startswith("return@"))
                                                     for reg in ARGUMENTS},
                        "argumentCallReturnDependencies": {
                            reg: sorted(int(event.removeprefix("return@"))
                                        for event in flow.values.get(register_keys.get(reg), ())
                                        if event.startswith("return@"))
                            for reg in ARGUMENTS},
                        "registerValues": {reg: _classify(state.get(register_keys.get(reg)))
                                           for reg in ARGUMENTS},
                    })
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
                            **({"calleeAccessPcodeIndex": access["pcodeIndex"]}
                               if include_stack_coordinates else {}),
                        })
                    results.append({
                        "callAddress": pc, "stackBindings": bindings,
                        "status": ("conditional-caller-stack-binding"
                                   if len(bindings) == len(parameter_accesses) else "unresolved"),
                        "priorNormalReturnCalls": list(crossed_calls),
                        "sourceDeclarationProved": False,
                        **({"callStackPointer": _classify(stack_pointer)}
                           if include_stack_coordinates else {}),
                    })
                    if len(results) == len(wanted) and audit is None:
                        return results
                # A prior call may change memory and caller-saved registers.
                # Only ABI-preserved register values survive this conditional replay.
                crossed_calls.append(pc)
                state = {key: value for key, value in state.items() if key in preserved_keys}
                stores.clear()
                if flow is not None:
                    flow.after_call(preserved_keys)
                    if "a0" in register_keys:
                        flow.values[register_keys["a0"]] = {f"return@{pc}"}
                continue
            if audit is not None and code in {"LOAD", "STORE"}:
                args = op["inputs"]
                if (len(args) != (2 if code == "LOAD" else 3)
                        or args[0].get("addressSpace") != "ram"):
                    audit["stop"] = {"instructionAddress": pc, "reason": "unsupported-memory-space"}
                    return results
                address = _classify(_value(args[1], state))
                access = {
                    "instructionAddress": pc, "opcode": code, "address": address,
                    "widthBytes": (op["output"] if code == "LOAD" else args[2])["size"],
                }
                if code == "LOAD":
                    access["readEventId"] = f"{pc:#x}:{index}"
                audit["memory"].append(access)
                if code == "STORE":
                    if include_stack_coordinates:
                        access["storedReadDependencies"] = sorted(flow.dependencies(args[2]))
                    value = _classify(_value(args[2], state))
                    if value["kind"] == "caller-stack":
                        audit["stackAddressStores"].append({
                            "instructionAddress": pc, "destination": address, "storedAddress": value,
                        })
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
            if flow is not None:
                flow.transfer(op, access)
            state = _transfer_with_constants(op, state) if audit is not None else _transfer(op, state)
    if audit is not None:
        audit["stop"] = {"reason": "end-of-inventory"}
    return results
