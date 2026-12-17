"""Join diagnostic RV64 call-site evidence and report open proof obligations."""
import argparse
import json
from pathlib import Path

from audit_fence_access_scope import mapped_read_evidence
from audit_fence_call_evidence import integer_format
from prepare_fence_context_candidate import digest
from riscv2x86_py.native_elf_runtime import parse
from riscv2x86_py.requirement_staging import atomic_json
from riscv2x86_py.program_machine_inventory import (
    conditional_ecall_return_diagnostics,
    derive,
    effective_region,
)


def format_bytes(raw, elf, address):
    mapping = mapped_read_evidence(elf, address, 1)
    sections, segments = mapping["sections"], mapping["loadSegments"]
    offset = mapping["fileOffset"]
    if (len(sections) != 1 or len(segments) != 1 or offset is None
            or sections[0]["flags"] & 1 or segments[0]["flags"] & 2):
        return None
    section, segment = sections[0], segments[0]
    extent = min(section["address"] + section["size"] - address,
                 segment["fileOffset"] + segment["fileSize"] - offset, 1024)
    end = raw.find(b"\0", offset, offset + extent)
    if end < 0:
        return None
    if any(address <= row["offset"] <= address + end - offset for row in elf["relocations"]):
        return None
    try:
        return raw[offset:end].decode("ascii")
    except UnicodeDecodeError:
        return None


def provider_readback(bindings, sysroot):
    """Read only observed guest paths within the declared sysroot."""
    root = sysroot.resolve(strict=True)
    images = {}
    results = []
    for binding in bindings:
        guest = binding.get("reportedProvider")
        row = {"symbol": binding["symbol"], "observedProvider": guest,
               "expectedDigest": binding.get("providerDigest")}
        if not guest or not Path(guest).is_absolute():
            results.append(dict(row, status="unsupported-provider-path"))
            continue
        try:
            path = (root / guest.lstrip("/")).resolve(strict=True)
            if not path.is_relative_to(root) or not path.is_file():
                results.append(dict(row, status="provider-outside-sysroot"))
                continue
            if path not in images:
                raw = path.read_bytes()
                images[path] = digest(raw), raw
            actual, raw = images[path]
            if actual != row["expectedDigest"]:
                results.append(dict(row, status="provider-digest-mismatch", actualDigest=actual))
                continue
            if str(path) != binding.get("providerPath"):
                results.append(dict(row, status="provider-path-mismatch", actualPath=str(path)))
                continue
            elf = parse(raw)
        except (OSError, ValueError) as exc:
            results.append(dict(row, status="provider-unavailable", detail=str(exc)))
            continue
        symbols = [item for item in elf["dynamicSymbols"]
                   if item["name"] == row["symbol"] and item["defined"]]
        status = "observed-provider-bytes-verified" if elf["machine"] == 243 and symbols else "provider-symbol-unresolved"
        results.append(dict(row, status=status, providerPath=str(path),
                            actualDigest=actual, dynamicDefinitions=symbols))
    return results



def bind_write_read_providers(raw, inventory, loader, sysroot):
    """Attach provider evidence to decoded calls while retaining effect obligations."""
    import re
    from observe_fence_loader import BINDING

    executable = loader.get("executable")
    image = digest(raw)
    if (inventory["executableDigest"] != image
            or loader.get("schemaVersion") != "riscv2x86.fence-loader-observation.v1"
            or loader.get("artifactDigests", {}).get(executable) != image
            or loader.get("status") != "observed" or loader.get("returnCode") != 0
            or loader.get("semanticApproval") is not False):
        raise ValueError("loader observation and write-read inventory do not bind the same ELF")
    logs = [(Path(path), expected) for path, expected in loader["logs"].items()
            if Path(path).name == "loader.log"]
    if len(logs) != 1:
        raise ValueError("expected one loader binding log")
    (log, expected), = logs
    raw_log = log.read_bytes()
    if digest(raw_log) != expected:
        raise ValueError("loader binding log digest mismatch")
    observed = {}
    for line in raw_log.decode(errors="replace").splitlines():
        match = BINDING.search(line)
        if match and match[1] == executable:
            version = re.fullmatch(r"\s*\[([^\]]+)\]\s*", line[match.end():])
            observed.setdefault((match[3], match[2]), set()).add(version[1] if version else None)

    elf = parse(raw, include_mappings=True)
    bindings = loader["observedExecutableBindings"]
    providers = provider_readback(bindings, sysroot)
    verified = {}
    for row in providers:
        versions = observed.get((row["symbol"], row["observedProvider"]), set())
        if row["status"] != "observed-provider-bytes-verified" or len(versions) != 1:
            continue
        version, = versions
        definitions = [symbol for symbol in row["dynamicDefinitions"]
                       if (symbol.get("version") or {}).get("name") == version]
        if version is not None and len(definitions) == 1:
            verified.setdefault((row["symbol"], version), []).append(
                dict(row, observedVersion=version, dynamicDefinitions=definitions))

    required = {}
    for relocation in elf["relocations"]:
        if relocation["section"] != ".rela.plt":
            continue
        for symbol in elf["dynamicSymbols"]:
            if (symbol["tableIndex"], symbol["entryIndex"]) == (
                    relocation["symbolTableIndex"], relocation["symbolIndex"]):
                required.setdefault(symbol["name"], set()).add(
                    (symbol.get("version") or {}).get("name"))
    observer = inventory["callerObserverCandidates"]
    frontier = observer["frontierEvidence"] or {}
    calls = [(row["instructionAddress"], row["dynamicSymbol"], row)
             for row in observer["calls"] if not row["targetsFenceSubject"]]
    for edge in frontier.get("fallthroughExternalTransfers", []):
        calls.append((frontier["decodedFallthrough"]["address"], edge["symbol"]["name"], None))

    obligations = []
    for address, symbol, call in calls:
        versions = required.get(symbol, set())
        version = next(iter(versions)) if len(versions) == 1 else None
        matches = verified.get((symbol, version), [])
        provider = matches[0] if len(matches) == 1 else {}
        format_address = (call or {}).get("registerValues", {}).get("a0", {})
        fmt = (format_bytes(raw, elf, format_address["value"])
               if symbol == "printf" and format_address.get("kind") == "constant" else None)
        obligations.append({
            "instructionAddress": address, "symbol": symbol, "requiredVersion": version,
            "providerDigest": provider.get("actualDigest"),
            "providerPath": provider.get("providerPath"),
            "providerBindingVerified": bool(provider),
            "readOnlyFormat": fmt,
            "argumentReadDependencies": (call or {}).get("argumentReadDependencies", {}),
            "argumentCallReturnDependencies": (call or {}).get("argumentCallReturnDependencies", {}),
            "effectsVerified": False,
        })
    return {
        "executableDigest": image, "loaderLogDigest": expected,
        "providerReadback": providers, "callEffectObligations": obligations,
        "externalEffectsProved": False, "semanticApproval": False,
    }

def machine_pairs(rows, inventory):
    """Pair adjacent calls on the audited prefix using a bound object read."""
    calls = inventory["callerObserverCandidates"]["calls"]
    bindings = {row["callAddress"]: row for row in inventory["conditionalCallerObjectBindings"]}
    output_sites = {row["instructionAddress"]: row for row in rows}
    pairs = []
    returned = (inventory.get("subjectReturnEvidence") or {}).get("returnedLoad") or {}
    for subject, consumer in zip(calls, calls[1:]):
        site = subject["instructionAddress"]
        output = output_sites.get(consumer["instructionAddress"])
        binding = bindings.get(site)
        if (not subject["targetsFenceSubject"] or output is None or binding is None
                or binding["status"] != "conditional-caller-stack-binding"):
            continue
        matches = []
        for slot in binding["stackBindings"]:
            start = slot["callerEntryStackOffset"]
            for register, events in output["argumentReadEvidence"].items():
                for event in events:
                    location = event["address"]
                    if (site < event["instructionAddress"] < output["instructionAddress"]
                            and location["kind"] == "caller-stack"
                            and location["entryStackOffset"] == start
                            and event["widthBytes"] == slot["widthBytes"]):
                        matches.append({"argumentRegister": register,
                                        "readEventId": event["readEventId"],
                                        "callerEntryStackOffset": start,
                                        "widthBytes": slot["widthBytes"]})
        if matches:
            pairs.append({"subjectCallAddress": site,
                          "consumerCallAddress": output["instructionAddress"],
                          "matchingObjectReads": matches,
                          "scope": "conditional-machine-prefix",
                          "sourceCallSiteBindingProved": False,
                          "subjectReturnValueProved": any(
                              slot["calleeAccessAddress"] == returned.get("address")
                              and slot["argumentRegister"] == returned.get("baseRegister")
                              and slot["widthBytes"] == returned.get("widthBytes")
                              for slot in binding["stackBindings"]),
                          "subjectReturnEvidence": inventory.get("subjectReturnEvidence"),
                          "subjectReturnDependentArguments": [
                              reg for reg, sites in output.get("argumentCallReturnDependencies", {}).items()
                              if site in sites and reg in output["argumentReadEvidence"]]})
    return pairs


def effect_obligations(report):
    providers = {row["symbol"]: row for row in report.get("providerReadback", [])
                 if row["status"] == "observed-provider-bytes-verified"}
    obligations = []
    for call in report["calls"]:
        provider = providers.get(call["symbol"])
        obligations.append({
            "instructionAddress": call["instructionAddress"], "symbol": call["symbol"],
            "providerDigest": provider["actualDigest"] if provider else None,
            "providerDefinition": provider["dynamicDefinitions"] if provider else [],
            "observedArgumentRegisters": sorted(call["argumentReadEvidence"]),
            "remaining": ["verify-output-and-other-observable-effects",
                          "verify-no-write-to-relevant-caller-stack-bytes"],
        })
    frontier = report["controlFlowFrontier"] or {}
    for transfer in frontier.get("fallthroughExternalTransfers", []):
        symbol = transfer.get("symbol", {}).get("name")
        provider = providers.get(symbol)
        obligations.append({
            "instructionAddress": (frontier.get("decodedFallthrough") or {}).get("address"),
            "symbol": symbol,
            "providerDigest": provider["actualDigest"] if provider else None,
            "providerDefinition": provider["dynamicDefinitions"] if provider else [],
            "remaining": ["prove-normal-path-guard-preservation-or-verify-failure-path-effects"],
        })
    return obligations


def extension_readback(raw, elf, facts, region):
    start = facts["virtualAddress"] + facts["byteSize"]
    end = region["virtualAddress"] + region["byteSize"]
    if region["virtualAddress"] != facts["virtualAddress"] or end <= start:
        return None
    mapping = mapped_read_evidence(elf, start, end - start)
    offset = mapping["fileOffset"]
    if offset is None or not mapping["loadSegments"][0]["flags"] & 1:
        return {"range": [start, end], "status": "executable-file-mapping-unresolved"}
    instructions = [item for item in region["instructions"] if start <= item["address"] < end]
    code = raw[offset:offset + end - start]
    cursor = start
    for item in instructions:
        if item["address"] != cursor:
            break
        cursor += len(bytes.fromhex(item["bytes"]))
    matches = (cursor == end and bytes.fromhex("".join(item["bytes"] for item in instructions)) == code)
    return {
        "range": [start, end], "fileOffset": offset, "bytesHex": code.hex(),
        "status": "bytes-replayed" if matches else "instruction-coverage-unresolved",
        "instructions": [{"address": item["address"], "bytes": item["bytes"],
                          "mnemonic": item.get("mnemonic")} for item in instructions],
        "controlOperations": [op for op in region["controlOperations"]
                              if start <= op["instructionAddress"] < end],
        "incomingDirectBranches": [edge for edge in region["directBranchBoundaryObservations"]
                                   if start <= edge["targetAddress"] < end],
    }


def provider_entry_edges(providers, symbols):
    """Decode bounded symbol regions from the exact provider bytes."""
    results = []
    for row in providers:
        if row["status"] != "observed-provider-bytes-verified" or row["symbol"] not in symbols:
            continue
        name = row["symbol"]
        result = {"symbol": name, "providerDigest": row["actualDigest"], "effectsProved": False}
        try:
            raw = Path(row["providerPath"]).read_bytes()
            if digest(raw) != row["actualDigest"]:
                raise ValueError("provider changed before entry decode")
            facts = derive(raw, name)
            region = effective_region(facts)
            definitions = {(item["value"], item["size"]) for item in row["dynamicDefinitions"]}
            elf = parse(raw, include_mappings=True)
            extension = extension_readback(raw, elf, facts, region)
            evidence = region.get("machineRegionEvidence")
            result["regionReadback"] = {
                "dynamicDefinitions": [
                    {"address": address, "byteSize": size,
                     "executableLoadSegments": [
                         segment for segment in mapped_read_evidence(elf, address, size)["loadSegments"]
                         if segment["flags"] & 1],
                    }
                    for address, size in sorted(definitions)
                ],
                "declaredDecoderRegion": {
                    "address": facts["virtualAddress"], "byteSize": facts["byteSize"],
                    "linearByteDecodeComplete": facts["linearByteDecodeComplete"],
                    "gaps": facts["gaps"],
                },
                "selectedDecoderRegion": {
                    "address": region["virtualAddress"], "byteSize": region["byteSize"],
                    "linearByteDecodeComplete": region["linearByteDecodeComplete"],
                },
                "machineRegionEvidence": evidence,
                "extensionReadback": extension,
            }
            if not region["linearByteDecodeComplete"]:
                raise ValueError("provider region incomplete")
            dynamic = elf["dynamicSymbols"]
            declared = facts["virtualAddress"], facts["byteSize"]
            current_definitions = {(item["value"], item["size"]) for item in dynamic
                                   if item["defined"] and item["type"] == 2 and item["name"] == name}
            if declared not in definitions & current_definitions:
                raise ValueError("declared decoder region does not match verified dynamic symbol extent")
            selected = region["virtualAddress"], region["byteSize"]
            expanded = selected != declared
            if expanded:
                declared_range = [declared[0], sum(declared)]
                selected_range = [selected[0], sum(selected)]
                if (not extension or extension["status"] != "bytes-replayed"
                        or not evidence or evidence.get("imageDigest") != row["actualDigest"]
                        or evidence.get("declaredRange") != declared_range
                        or evidence.get("machineRange") != selected_range
                        or evidence.get("allRetainedNormalEdgesBoundedOrExplicitCallExits") is not True):
                    raise ValueError("expanded decoder region lacks replayed bytes or bounded control flow")
            calls = [op for op in region["controlOperations"]
                     if op["opcode"] == "CALL" and op["inputs"] and op["inputs"][0]["space"] == "ram"]
            target_entries = []
            for call in calls:
                address = call["inputs"][0]["offset"]
                definitions = [item for item in dynamic if item["defined"] and item["type"] == 2
                               and item["value"] == address and item["size"] > 0]
                target_entries.append({"callAddress": call["instructionAddress"], "targetAddress": address,
                                       "dynamicDefinitions": definitions,
                                       "effectStatus": "unproved",
                                       "extentStatus": "dynamic-definition" if definitions
                                                       else "internal-target-extent-unresolved"})
            control = facts["machineControlPrerequisites"]
            reachable = set(control["reachableInstructionAddresses"])
            indirect = [op for op in region["controlOperations"]
                        if op["opcode"] in {"CALLIND", "BRANCHIND"}]
            if any(op["opcode"] == "CALLOTHER" for op in region["controlOperations"]):
                result["conditionalEcallReturnDiagnostics"] = conditional_ecall_return_diagnostics(
                    raw, region["machine"], region["instructions"], selected[0], sum(selected),
                    region["linearByteDecodeComplete"], region["memoryOperations"],
                    region["controlOperations"], other_entries=region["otherFunctionEntriesInRegion"],
                )
            result.update(status=("decoded-expanded-entry-transfers" if expanded
                                  else "decoded-entry-transfers"),
                          reachableMemoryOperations=[
                              op for op in region["memoryOperations"]
                              if op["instructionAddress"] in reachable
                          ],
                          controlFrontier={
                              "scope": "decoded-entry-normal-flow-with-unresolved-edges",
                              "normalControlFlowClosed": control["normalControlFlowClosed"],
                              "reasonCodes": control["reasonCodes"],
                              "reachedIndirectTransfers": [
                                  op for op in indirect if op["instructionAddress"] in reachable],
                              "indirectTransfersBeyondReplayedGraph": [
                                  op for op in indirect if op["instructionAddress"] not in reachable],
                              "branchEscapes": control["branchEscapes"],
                              "callSites": control["callSites"],
                          },
                          directCallTargets=target_entries,
                          entryAddress=region["virtualAddress"],
                          controlOperations=region["controlOperations"])
        except (OSError, ValueError, KeyError) as exc:
            result.update(status="entry-decode-unresolved", detail=str(exc))
        results.append(result)
    return results


def join(raw, inventory, audit, loader):
    image = digest(raw)
    if (inventory.get("executableDigest") != image or audit.get("executableDigest") != image
            or loader.get("artifactDigests", {}).get(loader.get("executable")) != image
            or loader.get("status") != "observed" or loader.get("returnCode") != 0):
        raise ValueError("input evidence does not identify the same observed ELF")
    elf = parse(raw, include_mappings=True)
    if elf["machine"] != 243:
        raise ValueError("expected RV64 executable")
    observer = inventory["callerObserverCandidates"]
    reads = {row["readEventId"]: row for row in observer["memory"] if row["opcode"] == "LOAD"}
    providers = loader["observedExecutableBindings"]
    rows = []
    for call in observer["calls"]:
        symbol = call.get("dynamicSymbol")
        if call["targetsFenceSubject"] or symbol is None:
            continue
        address = call["instructionAddress"]
        carrier = call["registerValues"].get("a0", {})
        fmt = format_bytes(raw, elf, carrier["value"]) if carrier.get("kind") == "constant" else None
        source_candidates = []
        if fmt is not None:
            for source in audit["calls"]:
                if source["target"]["name"] != symbol:
                    continue
                transfers = source["sameSymbolMachineTransferCandidates"]
                args = source["arguments"]
                if (not any(row["instructionAddress"] == address for row in transfers)
                        or integer_format(args)["status"] != "matched"
                        or json.loads(args[0]["stringLiteral"]) != fmt):
                    continue
                source_candidates.append(source)
        arities = {len(row["arguments"]) - 1 for row in source_candidates}
        dependencies = {}
        if len(arities) == 1 and 0 <= next(iter(arities)) <= 7:
            for index in range(1, next(iter(arities)) + 1):
                register = f"a{index}"
                ids = call["argumentReadDependencies"].get(register, [])
                if any(event not in reads for event in ids):
                    raise ValueError("unresolved argument read event")
                dependencies[register] = [reads[event] for event in ids]

        bindings = [row for row in providers if row["symbol"] == symbol]
        gaps = ["individual-source-call-site-binding", "provider-bound-call-effects",
                "cross-call-object-isolation"]
        if not source_candidates:
            gaps.append("machine-format-and-source-contract")
        if len(bindings) != 1 or not bindings[0].get("providerDigest"):
            gaps.append("unique-observed-provider")
        if not dependencies or any(not events for events in dependencies.values()):
            gaps.append("argument-read-dependencies")
        rows.append({"instructionAddress": address, "symbol": symbol,
                     "formatAddress": carrier.get("value") if fmt is not None else None,
                     "machineFormat": fmt, "argumentReadEvidence": dependencies,
                     "argumentCallReturnDependencies": call.get("argumentCallReturnDependencies", {}),
                     "compatibleSourceCallOrdinals": sorted(row["callOrdinal"] for row in source_candidates),
                     "observedProviderBindings": bindings, "remainingObligations": gaps})
    candidates = [{"instructionAddress": row["instructionAddress"],
                   "sourceOrdinals": row["compatibleSourceCallOrdinals"]}
                  for row in rows]
    return {"schemaVersion": "riscv2x86.fence-callsite-evidence-join.v1",
            "sourceCallSiteAmbiguities": [row for row in candidates if len(row["sourceOrdinals"]) != 1],
            "executableDigest": image, "calls": rows,
            "conditionalMachineCallPairs": machine_pairs(rows, inventory),
            "controlFlowFrontier": observer["frontierEvidence"],
            "readFlowAssumptions": observer["readFlowAssumptions"],
            "remainingObligations": ["reachable-path-and-stack-guard-effects",
                                     "observer-bound-read-order-equivalence"],
            "semanticApproval": False, "publicationAllowed": False}



def provider_successor_edges(providers, entries):
    """Replay symbol-backed direct successors once per provider and address."""
    by_provider = {(row["symbol"], row["actualDigest"]): row for row in providers
                   if row["status"] == "observed-provider-bytes-verified"}
    successors = {}
    for entry in entries:
        provider = by_provider[(entry["symbol"], entry["providerDigest"])]
        for call in entry.get("directCallTargets", []):
            definitions = call["dynamicDefinitions"]
            if definitions:
                key = (entry["providerDigest"], call["targetAddress"])
                successors[key] = dict(provider, symbol=definitions[0]["name"],
                                       dynamicDefinitions=definitions)
    return provider_entry_edges(
        list(successors.values()), {row["symbol"] for row in successors.values()})

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("elf", "inventory", "call-audit", "loader-observation", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--sysroot", type=Path)
    parser.add_argument("--decode-provider-entries", action="store_true")
    args = parser.parse_args()
    if args.decode_provider_entries and args.sysroot is None:
        parser.error("--decode-provider-entries requires --sysroot")
    paths = (args.inventory, args.call_audit, args.loader_observation)
    inputs = [path.read_bytes() for path in paths]
    report = join(args.elf.read_bytes(), *(json.loads(data) for data in inputs))
    report["inputDigests"] = dict(zip(("inventory", "callAudit", "loaderObservation"),
                                      map(digest, inputs)))
    if args.sysroot is not None:
        loader = json.loads(inputs[2])
        report["providerReadback"] = provider_readback(loader["observedExecutableBindings"], args.sysroot)
    report["callEffectObligations"] = effect_obligations(report)
    if args.decode_provider_entries:
        report["providerEntryEdges"] = provider_entry_edges(
            report["providerReadback"], {row["symbol"] for row in report["callEffectObligations"]})
        report["providerSuccessorEdges"] = provider_successor_edges(
            report["providerReadback"], report["providerEntryEdges"])
    atomic_json(args.output, report)
    print(f"FENCE_CALLSITE_JOIN={args.output}")


if __name__ == "__main__":
    main()
