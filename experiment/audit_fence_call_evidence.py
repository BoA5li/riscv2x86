"""Audit typed format arguments and byte-owned ELF transfers for fence context."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re

from riscv2x86_py.native_elf_runtime import parse
from riscv2x86_py.program_machine_inventory import derive, effective_region
from riscv2x86_py.requirement_staging import atomic_json

# An intentionally finite printf-family subset, using post-promotion C types.
INTEGER_FORMATS = {
    "d": {"": "int", "l": "long", "ll": "long long"},
    "i": {"": "int", "l": "long", "ll": "long long"},
    "u": {"": "unsigned int", "l": "unsigned long", "ll": "unsigned long long"},
    "o": {"": "unsigned int", "l": "unsigned long", "ll": "unsigned long long"},
    "x": {"": "unsigned int", "l": "unsigned long", "ll": "unsigned long long"},
    "X": {"": "unsigned int", "l": "unsigned long", "ll": "unsigned long long"},
}
TYPE_ALIASES = {"long int": "long", "long long int": "long long",
                "unsigned long int": "unsigned long",
                "unsigned long long int": "unsigned long long"}


def integer_format(arguments):
    if not arguments or arguments[0].get("expressionKind") != "StringLiteral":
        return {"status": "literal-format-required"}
    first_type = arguments[0].get("compilerType", {})
    if first_type.get("desugaredQualType", first_type.get("qualType")) not in {"char *", "const char *"}:
        return {"status": "ordinary-char-format-required"}
    try:
        fmt = json.loads(arguments[0]["stringLiteral"])
    except (TypeError, ValueError):
        return {"status": "unsupported-literal-encoding"}
    if not isinstance(fmt, str) or "\0" in fmt or not fmt.isascii():
        return {"status": "unsupported-literal-encoding"}

    expected = []
    cursor = 0
    while (percent := fmt.find("%", cursor)) >= 0:
        if fmt.startswith("%%", percent):
            cursor = percent + 2
            continue
        token = re.match(r"%(ll|l)?([diuoxX])", fmt[percent:])
        if token is None:
            return {"status": "unsupported-format-directive", "offset": percent}
        length, conversion = token.groups()
        expected.append(INTEGER_FORMATS[conversion][length or ""])
        cursor = percent + token.end()

    actual = []
    for argument in arguments[1:]:
        typ = argument.get("compilerType", {})
        spelling = typ.get("desugaredQualType", typ.get("qualType"))
        actual.append(TYPE_ALIASES.get(spelling, spelling))
    return {"status": "matched" if actual == expected else "argument-types-or-count-mismatch",
            "expectedTypes": expected, "actualTypes": actual}


def machine_region(raw, symbol):
    facts = effective_region(derive(raw, symbol))
    transfers = {row["entryAddress"]: row for row in facts["externalTransferIdentities"]}
    direct = []
    unresolved = []
    local_calls = []
    if facts["machine"] == 243:
        import pypcode
        from riscv2x86_py.rv64_local_return_effect import derive as local_effect
        context = pypcode.Context(facts["language"])
    for op in facts["controlOperations"]:
        if op["opcode"] not in {"CALL", "CALLIND", "BRANCHIND", "BRANCH"} or not op["inputs"]:
            continue
        target = transfers.get(op["inputs"][0]["offset"]) if op["inputs"][0].get("space") == "ram" else None
        if target is not None:
            direct.append({"instructionAddress": op["instructionAddress"],
                           "opcode": op["opcode"], "target": target})
        if (op["opcode"] in {"CALL", "CALLIND", "BRANCHIND"}
                and not (target and target.get("staticTargetIdentityChecked") is True)):
            local = None
            if facts["machine"] == 243 and op["opcode"] == "CALL" and target is not None:
                local = local_effect(raw, context, op["instructionAddress"], target["entryAddress"])
            if local is None:
                unresolved.append({"instructionAddress": op["instructionAddress"],
                                   "opcode": op["opcode"], "target": target})
            else:
                local_calls.append(local)
    return {"functionSymbol": symbol, "address": facts["virtualAddress"], "language": facts["language"],
            "codeDigest": facts["codeDigest"], "linearDecodeComplete": facts["linearByteDecodeComplete"],
            "directExternalTransfers": direct, "unresolvedCallOrIndirectTransfers": unresolved,
            "boundedLocalCallEffects": local_calls,
            "gaps": facts["gaps"]}


def call_groups(calls, regions, proposed):
    """Group source calls and machine transfers without inferring a site bijection."""
    observed = defaultdict(list)
    for call in calls:
        target = call.get("target") or {}
        observed[(call["caller"], target.get("name"), target.get("type"))].append(call)

    root_regions = [region for region in regions if region["functionSymbol"] == proposed]
    transfers = root_regions[0].get("directExternalTransfers", []) if len(root_regions) == 1 else []
    result = []
    for (caller, symbol, signature), group in observed.items():
        matches = [row for row in transfers if row["opcode"] == "CALL"
                   and row["target"]["disposition"] == "dynamic-jump-slot-trampoline"
                   and row["target"]["symbol"]["name"] == symbol]
        addresses = sorted({row["instructionAddress"] for row in matches})
        slots = sorted({row["target"]["slotAddress"] for row in matches})
        result.append({
            "callerIdentity": caller,
            "symbol": symbol,
            "declaredType": signature,
            "sourceCallOrdinals": [call["callOrdinal"] for call in group],
            "sourceCallCount": len(group),
            "rootRegionTransferAddresses": addresses,
            "rootRegionTransferCount": len(addresses),
            "dynamicSlotAddresses": slots,
            "rootRegionCountMatchesSourceGroup": bool(addresses) and len(addresses) == len(group),
            "individualCallSiteBindingProved": False,
            "externalEffectsProved": False,
        })
    return result


def startup_evidence(raw, elf, entry, entry_region, observation, proposed):
    from riscv2x86_py.rv64_startup_arguments import associate as associate_startup
    startup_arguments = associate_startup(raw, elf, entry, entry_region, observation)
    application = startup_arguments.get("callbackCarriers", {}).get("applicationEntry", {})
    startup_arguments["matchesProposedSourceEntry"] = application.get("definedFunctionSymbols") == [proposed]
    from riscv2x86_py.rv64_callback_tables import (
        constant_callback_return, first_indirect_call, inventory as callback_inventory,
    )
    callback_tables = callback_inventory(raw, elf)
    initialization = startup_arguments.get("callbackCarriers", {}).get("initialize", {})
    callback_address = initialization.get("address")
    definitions = {row["size"] for row in elf["staticSymbols"] + elf["dynamicSymbols"]
                   if row["defined"] and row["type"] == 2 and row["value"] == callback_address
                   and row["size"] > 0}
    initialization_call = None
    initialization_return = None
    if len(definitions) == 1 and entry_region.get("language"):
        import pypcode
        slots = {row["slotAddress"]: row["fileTargetAddress"]
                 for row in callback_tables["init"]["slots"] if row["usableFileTarget"]}
        context = pypcode.Context(entry_region["language"])
        initialization_call = first_indirect_call(
            raw, context, callback_address, callback_address + next(iter(definitions)), slots)
        if initialization_call is not None:
            call = initialization_call["instructions"][-1]
            initialization_return = constant_callback_return(
                raw, context, initialization_call["fileTargetAddress"], call["address"] + call["size"])
    return {
        "startupArguments": startup_arguments,
        "callbackTables": callback_tables,
        "initializationFirstCall": initialization_call,
        "initializationCallbackReturn": initialization_return,
    }


def collect(report, raw):
    observation = report["loaderObservation"]
    image_digest = "sha256:" + sha256(raw).hexdigest()
    if (report.get("schemaVersion") != "riscv2x86.fence-context-replay.v1"
            or report.get("executableRebuildByteMatched") is not True
            or report.get("loaderReplayMatched") is not True
            or report.get("semanticApproval") is not False
            or image_digest != report["build"]["executableDigest"]
            or image_digest != observation["artifactDigests"].get(observation["executable"])):
        raise ValueError("fence context replay or ELF digest mismatch")
    elf = parse(raw)
    entry = observation["elfEntry"]
    if elf["machine"] != 243 or entry != int.from_bytes(raw[24:32], "little"):
        raise ValueError("RV64 ELF entry differs from observation")
    entry_symbols = {row["name"] for row in elf["staticSymbols"]
                     if row["defined"] and row["type"] == 2 and row["value"] == entry and row["size"]}
    proposed = report["sourceAudit"]["proposedEntry"]
    symbols = sorted({proposed} | entry_symbols) if len(entry_symbols) == 1 else [proposed]
    regions = []
    for symbol in symbols:
        try:
            regions.append(machine_region(raw, symbol))
        except (ValueError, ImportError) as exc:
            regions.append({"functionSymbol": symbol, "inspectionFailure": str(exc)})
    entry_region = next((region for region in regions if region.get("address") == entry), {})
    startup = startup_evidence(raw, elf, entry, entry_region, observation, proposed)
    calls = []
    for call in report["externalCallEvidence"]:
        target = call.get("target") or {}
        format_result = (integer_format(call["arguments"])
                         if target.get("name") == "printf" and target.get("type") == "int (const char *, ...)"
                         else {"status": "format-interface-not-registered"})
        matches = [
            {"region": region["functionSymbol"], "instructionAddress": row["instructionAddress"]}
            for region in regions for row in region.get("directExternalTransfers", [])
            if row["target"]["disposition"] == "dynamic-jump-slot-trampoline"
            and row["target"]["symbol"]["name"] == target.get("name")
        ]
        calls.append({**call, "formatArgumentAudit": format_result,
                      "sameSymbolMachineTransferCandidates": matches})
    return {"schemaVersion": "riscv2x86.fence-call-evidence-audit.v1",
            "executableDigest": image_digest, "elfEntry": entry,
            "entrySymbolCandidates": sorted(entry_symbols), "machineRegions": regions,
            **startup,
            "calls": calls, "externalCallGroups": call_groups(calls, regions, proposed),
            "remainingObligations": report["remainingObligations"],
            "semanticApproval": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("replay", "elf", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    result = collect(json.loads(args.replay.read_text()), args.elf.read_bytes())
    atomic_json(args.output, result)
    print(json.dumps({
        "callbackSlotCounts": {role: len(table["slots"]) for role, table in result["callbackTables"].items()},
        "initializationFirstCall": {key: (result["initializationFirstCall"] or {}).get(key)
                                    for key in ("status", "instructionAddress", "slotAddress", "fileTargetAddress")},
        "initializationCallbackReturn": {key: (result["initializationCallbackReturn"] or {}).get(key)
                                         for key in ("status", "entryAddress", "returnAddress", "runtimeInvocationProved")},
        "formatStatuses": Counter(row["formatArgumentAudit"]["status"] for row in result["calls"]),
        "regions": [{k: v for k, v in row.items() if k in
                     {"functionSymbol", "linearDecodeComplete", "inspectionFailure"}}
                    for row in result["machineRegions"]],
        "startupArguments": {key: result["startupArguments"].get(key) for key in
                             ("status", "callbackCarriers", "matchesProposedSourceEntry")},
        "externalCallGroups": [
            {key: row[key] for key in ("symbol", "sourceCallCount", "rootRegionTransferCount",
                                      "rootRegionCountMatchesSourceGroup", "individualCallSiteBindingProved")}
            for row in result["externalCallGroups"]
        ],
        "unresolvedTransferCounts": {
            row["functionSymbol"]: len(row["unresolvedCallOrIndirectTransfers"])
            for row in result["machineRegions"] if "unresolvedCallOrIndirectTransfers" in row
        },
        "semanticApproval": result["semanticApproval"],
    }))
    print(f"FENCE_CALL_AUDIT={args.output}")


if __name__ == "__main__":
    main()
