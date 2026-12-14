"""Recompute constant arguments on a bounded RV64 startup prefix."""
from operator import add, and_, lshift, sub

from .rv64_local_return_effect import _instruction, derive as local_effect

MASK = (1 << 64) - 1
ARITHMETIC = {"INT_ADD": add, "INT_SUB": sub, "INT_AND": and_, "INT_LEFT": lshift}
# Registered argument positions for the RV64 GNU/Linux startup interface.
CALLBACK_REGISTERS = {"applicationEntry": "a0", "initialize": "a3",
                      "finalize": "a4", "loaderFinalize": "a5"}


def replay(raw, context, entry, transfer_address, transfer_target):
    """Return constant callback carriers, with memory values left unknown."""
    registers = {}
    pc = entry
    instructions = []
    for _ in range(64):
        if pc > transfer_address:
            return None
        decoded = _instruction(raw, pc, context)
        if decoded is None:
            return None
        instruction, ops = decoded
        instructions.append(instruction)
        if pc == transfer_address:
            if (len(ops) != 1 or ops[0].opcode.name != "BRANCH" or len(ops[0].inputs) != 1
                    or ops[0].inputs[0].space.name != "ram"
                    or ops[0].inputs[0].offset != transfer_target):
                return None
            return {"instructions": instructions,
                    "callbackCarriers": {role: {"register": reg, "address": registers.get(reg)}
                                         for role, reg in CALLBACK_REGISTERS.items()}}

        if ops and ops[-1].opcode.name == "CALL":
            args = ops[-1].inputs
            if len(args) != 1 or args[0].space.name != "ram":
                return None
            effect = local_effect(raw, context, pc, args[0].offset)
            if effect is None:
                return None
            registers.update(effect["registerWrites"])
            pc = effect["returnAddress"]
            continue

        temporary = {}

        def read(var):
            if var.space.name == "const" and 0 < var.size <= 8:
                return var.offset & ((1 << (8 * var.size)) - 1)
            if var.size != 8:
                return None
            if var.space.name == "register":
                return registers.get(var.getRegisterName())
            if var.space.name == "unique":
                return temporary.get(var.offset)
            return None

        for op in ops:
            code = op.opcode.name
            out = op.output
            if out is None or out.size != 8:
                return None
            if code == "LOAD" and len(op.inputs) == 2:
                value = None
            elif code == "COPY" and len(op.inputs) == 1:
                value = read(op.inputs[0])
            elif code in ARITHMETIC and len(op.inputs) == 2:
                left, right = map(read, op.inputs)
                value = (ARITHMETIC[code](left, right) & MASK
                         if left is not None and right is not None
                         and (code != "INT_LEFT" or right < 64) else None)
            else:
                return None
            if out.space.name == "register" and out.getRegisterName() not in {"", "pc", "zero"}:
                registers[out.getRegisterName()] = value
            elif out.space.name == "unique":
                temporary[out.offset] = value
            else:
                return None
        pc += instruction["size"]
    return None


def associate(raw, elf, entry, region, observation):
    """Bind replayed carriers to ELF symbols and the observed startup provider."""
    import pypcode

    if (region.get("address") != entry or not region.get("linearDecodeComplete")
            or not region.get("language")):
        return {"status": "entry-region-not-available"}
    transfers = [row for row in region["directExternalTransfers"]
                 if row["target"]["disposition"] == "dynamic-jump-slot-trampoline"
                 and row["target"]["symbol"]["name"] == "__libc_start_main"]
    providers = [row for row in observation["observedExecutableBindings"]
                 if row["symbol"] == "__libc_start_main" and row.get("providerPath")
                 and row.get("providerDigest")]
    if len(transfers) != 1 or len(providers) != 1:
        return {"status": "startup-transfer-or-provider-ambiguous"}

    transfer = transfers[0]
    result = replay(raw, pypcode.Context(region["language"]), entry,
                    transfer["instructionAddress"], transfer["target"]["entryAddress"])
    if result is None:
        return {"status": "startup-argument-prefix-unproved"}
    for carrier in result["callbackCarriers"].values():
        carrier["definedFunctionSymbols"] = sorted({
            symbol["name"] for symbol in elf["staticSymbols"] + elf["dynamicSymbols"]
            if symbol["defined"] and symbol["type"] == 2 and symbol["value"] == carrier["address"]
        })
    return {**result, "status": "bounded-startup-argument-replay",
            "machineTransfer": transfer, "observedProvider": providers[0],
            "startupCallbackEffectsProved": False, "observerIsolationProved": False}
