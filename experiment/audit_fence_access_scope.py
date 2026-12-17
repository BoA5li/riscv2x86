"""Collect a byte-bound fence access inventory without granting equivalence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from riscv2x86_py.native_elf_runtime import parse
from riscv2x86_py.program_machine_inventory import derive, effective_region
from riscv2x86_py.requirement_staging import atomic_json
from riscv2x86_py.rv64_fence_access_provenance import trace
from riscv2x86_py.rv64_fence_caller_binding import bind_prefix


def memory_rows(region, roles, before=None, after=None):
    return [{"address": row["instructionAddress"], "opcode": row["opcode"],
             "pcodeIndex": row["pcodeIndex"], "addressInput": row["inputs"][1],
             "widthBytes": (row["output"] if row["opcode"] == "LOAD" else row["inputs"][2])["size"]}
            for row in region["memoryOperations"]
            if row["opcode"] in roles
            and (before is None or row["instructionAddress"] < before)
            and (after is None or row["instructionAddress"] > after)]


def mapped_read_evidence(elf, start, width):
    end = start + width
    sections = [item for item in elf["allocatedSections"]
                if item["address"] <= start and end <= item["address"] + item["size"]]
    segments = [item for item in elf["loadSegments"]
                if item["address"] <= start and end <= item["address"] + item["memorySize"]]
    evidence = {"sections": sections, "loadSegments": segments, "fileOffset": None}
    if len(segments) == 1:
        segment = segments[0]
        displacement = start - segment["address"]
        if displacement + width <= segment["fileSize"]:
            evidence["fileOffset"] = segment["fileOffset"] + displacement
    return evidence


def frontier_evidence(audit, root):
    stop = audit["stop"]
    if stop is None or "instructionAddress" not in stop:
        return None
    address = stop["instructionAddress"]
    instructions = root["instructions"]
    by_address = {row["address"]: row for row in instructions}
    row = by_address[address]
    edges = [op for op in root["controlOperations"] if op["instructionAddress"] == address]
    fallthrough = address + len(bytes.fromhex(row["bytes"]))
    return {"instruction": row, "controlOperations": edges,
            "inputReadDependencies": stop.get("inputReadDependencies", []),
            "decodedFallthrough": by_address.get(fallthrough),
            "directTargets": [by_address.get(op["inputs"][0]["offset"]) for op in edges
                              if op["inputs"] and op["inputs"][0]["space"] == "ram"],
            "fallthroughExternalTransfers": [
                transfer for transfer in root["externalTransferIdentities"]
                if any(op["instructionAddress"] == fallthrough and op["inputs"]
                       and op["opcode"] == "CALL" and op["inputs"][0]["space"] == "ram"
                       and op["inputs"][0]["offset"] == transfer["entryAddress"]
                       for op in root["controlOperations"])
            ],
            "requiresControlFlowProof": True}


def ordering_obligations(audit, sites, successors, before_ops):
    # Instruction order on the replayed prefix is evidence of candidate events.
    # Callee effects and path feasibility require separate evidence.
    pending_accesses = []
    pending_calls = []
    memory = sorted(audit["memory"], key=lambda row: row["instructionAddress"])
    cursor = 0
    selected = set(sites)
    obligations = []
    for call in audit["calls"]:
        address = call["instructionAddress"]
        while cursor < len(memory) and memory[cursor]["instructionAddress"] < address:
            row = memory[cursor]
            if row["opcode"] in before_ops:
                pending_accesses.append(row)
            cursor += 1
        if address in selected:
            obligations.append({"callAddress": address,
                                "callerPredecessorCandidatesSincePreviousSite": pending_accesses,
                                "precedingCallsSincePreviousSite": pending_calls,
                                "subjectSuccessorAccesses": successors})
            pending_accesses = []
            pending_calls = []
        pending_calls.append(address)
    return obligations


def observer_candidates(audit, elf, root, subject_address):
    """Attach ELF provenance to fixed reads without asserting effects or isolation."""
    symbols = elf["staticSymbols"] + elf["dynamicSymbols"]
    for row in audit["memory"]:
        address = row["address"]
        if address["kind"] != "constant":
            continue
        start, width = address["value"], row["widthBytes"]
        row["elfMapping"] = mapped_read_evidence(elf, start, width)
        row["coveringElfSymbols"] = sorted({s["name"] for s in symbols
            if s["defined"] and s["size"] > 0 and s["value"] <= start
            and start + width <= s["value"] + s["size"]})
        row["overlappingRelocations"] = [r for r in elf["relocations"]
                                         if start <= r["offset"] < start + width]
    transfers = {row["entryAddress"]: row for row in root["externalTransferIdentities"]}
    for call in audit["calls"]:
        address = call["directTarget"]
        target = transfers.get(address) or {}
        call["targetsFenceSubject"] = address == subject_address
        call["staticTargetDisposition"] = target.get("disposition")
        call["dynamicSymbol"] = (target.get("symbol") or {}).get("name")
        call["callerStackAddressRegisters"] = [reg for reg, value in call["registerValues"].items()
                                                if value["kind"] == "caller-stack"]
    audit["frontierEvidence"] = frontier_evidence(audit, root)
    return audit


def collect(raw, previous, translated, caller, subject, binding_limit=0, *, source=None):
    image = "sha256:" + sha256(raw).hexdigest()
    if source is None and (previous.get("executableDigest") != image
                           or previous.get("semanticApproval") is not False):
        raise ValueError("ELF does not match the observer audit")
    findings = [row for row in translated["findings"]
                if row.get("sourceModelDiagnostics", {}).get("sourceFenceOrdering")]
    if len(findings) != 1:
        raise ValueError("expected one structured source fence diagnostic")
    finding = findings[0]
    order = finding["sourceModelDiagnostics"]["sourceFenceOrdering"]
    if source is not None:
        verify_write_read_subject(source, finding, subject)
    roles = {"R": "LOAD", "W": "STORE"}
    before_ops = {roles[k] for k in order["predecessors"]}
    after_ops = {roles[k] for k in order["successors"]}
    body = effective_region(derive(raw, subject))
    root = effective_region(derive(raw, caller))
    if not all(item["linearByteDecodeComplete"] and item["machine"] == 243 for item in (body, root)):
        raise ValueError("expected complete RV64 region decoding")
    fences = [row for row in body["instructions"]
              if row["bytes"] == finding["machineCodeHex"]]
    if len(fences) != 1:
        raise ValueError("source fence bytes do not identify a unique subject instruction")
    fence = fences[0]["address"]
    return_evidence = {}
    access_provenance = trace(body, fence, return_evidence=return_evidence)
    calls = sorted({row["instructionAddress"] for row in root["controlOperations"]
                    if row["opcode"] == "CALL" and len(row["inputs"]) == 1
                    and row["inputs"][0].get("space") == "ram"
                    and row["inputs"][0]["offset"] == body["virtualAddress"]})
    selected = calls if source is not None else calls[:binding_limit]
    parameter_accesses = [row for row in (access_provenance or [])
                          if row["address"] > fence and row["baseKind"] == "entry-argument"
                          and row["opcode"] in after_ops]
    prefix_audit = {}
    bindings = bind_prefix(root, selected, parameter_accesses, audit=prefix_audit,
                           include_stack_coordinates=source is not None)
    elf = parse(raw, include_mappings=True)
    observer_evidence = observer_candidates(prefix_audit, elf, root, body["virtualAddress"])
    return {
        "schemaVersion": "riscv2x86.fence-access-inventory.v1",
        "executableDigest": image, "fenceAddress": fence, "sourceOrdering": order,
        "subject": subject, "caller": caller, "directCallerSites": calls,
        "subjectInstructionOrderPredecessorAccesses": memory_rows(body, before_ops, before=fence),
        "subjectInstructionOrderSuccessorAccesses": memory_rows(body, after_ops, after=fence),
        "callerPredecessorKindAccesses": memory_rows(root, before_ops),
        "callerSuccessorKindAccesses": memory_rows(root, after_ops),
        "callerControlTransfers": root["controlOperations"],
        "scope": "decoded-instruction-inventory",
        "selectedCallerBindingSites": selected,
        "conditionalCallerObjectBindings": bindings,
        "callerObserverCandidates": observer_evidence,
        "callerObserverScope": "straight-line-prefix-conditional-on-prior-normal-ABI-returns",
        "callerOrderingObligations": ordering_obligations(
            observer_evidence, selected, memory_rows(body, after_ops, after=fence), before_ops),
        "externalEffectsProved": False,
        "subjectAffineAccessProvenance": access_provenance,
        "subjectReturnEvidence": return_evidence or None,
        "accessObjectIdentityProved": False, "observerIsolationProved": False,
        "semanticApproval": False,
        **({"writeReadAudit": write_read_audit(
            calls, bindings, observer_evidence, access_provenance,
            memory_rows(body, {"STORE"}, before=fence), memory_rows(body, {"LOAD"}, after=fence)),
            "subjectWriteFootprint": subject_write_footprint(body, access_provenance),
            "callScopeEvidence": call_scope_evidence(
                elf, body["virtualAddress"], calls, observer_evidence),
            "sourceDigest": finding["sourceDigest"],
            "sourceBuildBindingVerified": False} if source is not None else {}),
    }





def subject_write_footprint(body, provenance):
    """Replay a straight-line subject and account for every decoded store."""
    decoded = memory_rows(body, {"STORE"})
    stores = [row for row in provenance or () if row["opcode"] == "STORE"]
    keys = lambda rows: {(row["address"], row["pcodeIndex"], row["widthBytes"]) for row in rows}
    complete = (provenance is not None and len(decoded) == len(stores)
                and keys(decoded) == keys(stores)
                and all(row["baseKind"] == "entry-stack"
                        and row["offsetBytes"] < row["offsetBytes"] + row["widthBytes"] <= 0
                        for row in stores))
    return {"scope": "straight-line-normal-return",
            "stackOnlyWriteFootprint": complete, "stores": stores}

def call_scope_evidence(elf, subject_address, expected_sites, observer):
    """Record ELF entry exposure and prefix coverage without assuming closure."""
    definitions = [symbol for symbol in elf["staticSymbols"] + elf["dynamicSymbols"]
                   if symbol["defined"] and symbol["value"] == subject_address]
    definition_keys = {(row["tableIndex"], row["entryIndex"]) for row in definitions}
    exports = [row["name"] for row in elf["dynamicSymbols"]
               if (row["tableIndex"], row["entryIndex"]) in definition_keys
               and row["binding"] in (1, 2, 10) and row["visibility"] in (0, 3)]
    references = [row for row in elf["relocations"]
                  if (row["symbolTableIndex"], row["symbolIndex"]) in definition_keys
                  or (row["symbolIndex"] == 0 and row.get("addend") == subject_address)]
    observed_sites = {row["instructionAddress"] for row in observer["calls"]
                      if row["targetsFenceSubject"]}
    expected_sites = set(expected_sites)
    return {
        "subjectAddress": subject_address,
        "definedAliases": sorted({row["name"] for row in definitions}),
        "dynamicExports": sorted(set(exports)),
        "relocationReferences": references,
        "decodedDirectSites": sorted(expected_sites),
        "replayedDirectSites": sorted(observed_sites),
        "allDecodedSitesReplayed": bool(expected_sites) and expected_sites == observed_sites,
        "controlFlowFrontier": observer["frontierEvidence"],
        "entryScopeClosed": False,
    }

def verify_write_read_subject(source, finding, subject):
    from riscv2x86_py.l3_fence_machine import mechanism

    fragment = finding["fragment"]
    start, end = finding["rewriteBeginOffset"], finding["rewriteEndOffset"]
    digest = "sha256:" + sha256(source).hexdigest()
    if (finding["sourceDigest"] != digest or fragment["enclosingFunction"] != subject
            or not 0 <= start < end <= len(source)
            or source[start:end] != finding["rawSourceText"].encode()):
        raise ValueError("source bytes do not match the translated fence finding")
    decoded = mechanism(bytes.fromhex(finding["machineCodeHex"]), 243)
    order = finding["sourceModelDiagnostics"]["sourceFenceOrdering"]
    pairs = decoded["orderedPairs"]
    if (["W", "R"] not in pairs or pairs != order["orderedPairs"]
            or decoded["predecessors"] != order["predecessors"]
            or decoded["successors"] != order["successors"]
            or any(set(pair) - {"R", "W"} for pair in pairs)
            or order["memoryDomain"] != "ordinary-coherent-memory"):
        raise ValueError("expected matching ordinary-memory write-read fence masks")



def local_write_read_relations(stores, loads, provenance):
    """Describe actual byte-range relations in the callee entry stack frame."""
    known = {(row["address"], row["pcodeIndex"], row["opcode"]): row
             for row in provenance or ()}
    pairs = []
    for store in stores:
        for load in loads:
            before, after = (
                known.get((row["address"], row["pcodeIndex"], row["opcode"]))
                for row in (store, load)
            )
            relation = "unresolved-base-relation"
            if all(row and row["baseKind"] == "entry-stack" for row in (before, after)):
                a, b = before["offsetBytes"], after["offsetBytes"]
                aw, bw = before["widthBytes"], after["widthBytes"]
                if (a, aw) == (b, bw):
                    relation = "same-frame-exact-range"
                elif a + aw <= b or b + bw <= a:
                    relation = "same-frame-disjoint-ranges"
                else:
                    relation = "same-frame-overlapping-ranges"
            pairs.append({"store": store, "load": load, "rangeRelation": relation})
    return pairs


def project_callsite_ranges(local_pairs, bindings, provenance):
    """Project affine callee stores and bound argument reads into caller coordinates."""
    accesses = {(row["address"], row["pcodeIndex"], row["opcode"]): row
                for row in provenance or ()}
    projected = []
    for site in bindings:
        stack_pointer = site.get("callStackPointer", {})
        if stack_pointer.get("kind") != "caller-stack":
            continue
        entry = stack_pointer["entryStackOffset"]
        by_load = {(row["calleeAccessAddress"], row["calleeAccessPcodeIndex"]): row
                   for row in site["stackBindings"]}
        for pair in local_pairs:
            if pair["rangeRelation"] != "unresolved-base-relation":
                continue
            store, load = pair["store"], pair["load"]
            before = accesses.get((store["address"], store["pcodeIndex"], "STORE"))
            after = accesses.get((load["address"], load["pcodeIndex"], "LOAD"))
            binding = by_load.get((load["address"], load["pcodeIndex"]))
            if (not before or before["baseKind"] != "entry-stack"
                    or not after or after["baseKind"] != "entry-argument"
                    or binding is None or binding["argumentRegister"] != after["baseRegister"]
                    or binding["widthBytes"] != load["widthBytes"]
                    or before["widthBytes"] != store["widthBytes"]):
                continue
            start = entry + before["offsetBytes"]
            stop = start + store["widthBytes"]
            read = binding["callerEntryStackOffset"]
            read_stop = read + load["widthBytes"]
            if not (start < stop <= entry <= read < read_stop <= 0):
                continue
            projected.append({
                "callAddress": site["callAddress"],
                "storeAddress": store["address"], "storePcodeIndex": store["pcodeIndex"],
                "loadAddress": load["address"], "loadPcodeIndex": load["pcodeIndex"],
                "calleeStoreRangeInCallerFrame": [start, stop],
                "argumentReadRangeInCallerFrame": [read, read_stop],
                "rangeRelation": "disjoint-at-callsite",
                "conditionalOnPriorNormalReturnCalls": site["priorNormalReturnCalls"],
            })
    return projected

def write_read_audit(sites, bindings, observer, provenance, stores, loads):
    """Separate exact-range evidence from still-open write-read obligations."""
    indexed = {row["callAddress"]: row for row in bindings}

    def same_range(binding):
        store = binding["initializationStore"]
        return (store["entryStackOffset"] == binding["callerEntryStackOffset"]
                and store["widthBytes"] == binding["widthBytes"])

    rows = [{
        "callAddress": site,
        "bindingStatus": indexed.get(site, {}).get("status", "unresolved"),
        "exactRangeInitializationCandidates": [
            binding for binding in indexed.get(site, {}).get("stackBindings", [])
            if same_range(binding)
        ],
    } for site in sites]
    # Local spill/reload pairs remain separate from caller-frame candidates.
    # Distinct offsets alone do not establish observer isolation.
    external_calls = [row for row in observer["calls"] if not row["targetsFenceSubject"]]
    local_pairs = local_write_read_relations(stores, loads, provenance)
    projected = project_callsite_ranges(local_pairs, bindings, provenance)
    return {
        "directCallSites": rows,
        "subjectWriteReadRangeRelations": local_pairs,
        "callsiteWriteReadRangeRelations": projected,
        "callerStackAddressStores": observer.get("stackAddressStores", []),
        "externalCallBoundaries": [{
            "instructionAddress": row["instructionAddress"],
            "symbol": row["dynamicSymbol"],
            "knownStackAddressRegisters": row["callerStackAddressRegisters"],
            "unresolvedArgumentRegisters": [
                register for register, value in row["registerValues"].items()
                if value["kind"] == "unresolved"
            ],
            "effectsVerified": False,
        } for row in external_calls],
        "exactRangeCandidateSiteCount": sum(bool(row["exactRangeInitializationCandidates"])
                                            for row in rows),
        "subjectWriteCandidates": stores,
        "subjectReadCandidates": loads,
        "subjectAffineAccessProvenance": provenance,
        "callerWriteCandidates": [row for row in observer["memory"] if row["opcode"] == "STORE"],
        "externalOrUnclosedCalls": [row["instructionAddress"] for row in observer["calls"]
                                    if not row["targetsFenceSubject"]],
        "controlFlowFrontier": observer["stop"],
        "remainingProofObligations": ["source-build-binding", "call-scope-closure",
                                      "external-effects", "write-read-observer-isolation"],
        "writeReadOrderingProved": False,
    }


def replay_write_read_build(compiler, source, expected):
    """Replay the RV64 evidence build without touching the supplied artifact."""
    import shutil
    import subprocess
    from tempfile import TemporaryDirectory
    from replay_fence_context import source_build_commands

    executable = shutil.which(compiler)
    if executable is None:
        raise ValueError("RV64 build replay compiler unavailable: " + compiler)
    executable = str(Path(executable).resolve())
    with TemporaryDirectory(prefix="rv2x86-wr-build-") as tmp:
        directory = Path(tmp)
        obj = directory / source.with_suffix(".o").name
        rebuilt = directory / source.with_suffix(".elf").name
        commands = source_build_commands(executable, source.resolve(), obj, rebuilt)
        for command in commands:
            subprocess.run(command, check=True, timeout=120)
        rebuilt_bytes = rebuilt.read_bytes()
    return {
        "commands": [list(map(str, command)) for command in commands],
        "compilerDigest": "sha256:" + sha256(Path(executable).read_bytes()).hexdigest(),
        "rebuiltElfDigest": "sha256:" + sha256(rebuilt_bytes).hexdigest(),
        "byteMatched": rebuilt_bytes == expected,
    }



def guard_slot_evidence(observer):
    """Locate a guard save/reload chain and its outstanding memory obligations."""
    frontier = observer.get("frontierEvidence") or {}
    failures = [edge for edge in frontier.get("fallthroughExternalTransfers", [])
                if edge["symbol"]["name"] == "__stack_chk_fail"]
    comparisons = [op for op in frontier.get("instruction", {}).get("structuredPcode", [])
                   if op["opcode"] == "INT_EQUAL"]
    branches = frontier.get("controlOperations", [])
    if (len(failures) != 1 or len(comparisons) != 1 or len(branches) != 1
            or branches[0]["opcode"] != "CBRANCH"
            or comparisons[0]["output"] != branches[0]["inputs"][-1]):
        return {"status": "guard-comparison-unresolved", "failureEdgeExcluded": False}

    dependencies = {event for group in frontier["inputReadDependencies"] for event in group}
    reads = [row for row in observer["memory"] if row.get("readEventId") in dependencies]
    guard_reads = sorted((row for row in reads if any(
        rel["symbol"] == "__stack_chk_guard" and rel["offset"] == row["address"].get("value")
        for rel in row.get("overlappingRelocations", []))), key=lambda row: row["instructionAddress"])
    slot_reads = [row for row in reads if row["address"]["kind"] == "caller-stack"]
    if len(reads) != 3 or len(guard_reads) != 2 or len(slot_reads) != 1:
        return {"status": "guard-read-chain-unresolved", "failureEdgeExcluded": False}
    initial, recheck = guard_reads
    reload = slot_reads[0]
    width = reload["widthBytes"]
    if (initial["address"] != recheck["address"]
            or initial["widthBytes"] != width or recheck["widthBytes"] != width):
        return {"status": "guard-location-mismatch", "failureEdgeExcluded": False}

    stores = [row for row in observer["memory"] if row["opcode"] == "STORE"]
    saves = [row for row in stores if initial["instructionAddress"] < row["instructionAddress"]
             < reload["instructionAddress"] and row["address"] == reload["address"]
             and row["widthBytes"] == width
             and row.get("storedReadDependencies") == [initial["readEventId"]]]
    if len(saves) != 1:
        return {"status": "guard-save-unresolved", "failureEdgeExcluded": False}
    save, = saves
    offset = reload["address"]["entryStackOffset"]
    intervening = []
    for row in stores:
        if not save["instructionAddress"] < row["instructionAddress"] < recheck["instructionAddress"]:
            continue
        address = row["address"]
        if address["kind"] == "caller-stack":
            start = address["entryStackOffset"]
            if start + row["widthBytes"] <= offset or start >= offset + width:
                continue
        intervening.append(row["instructionAddress"])
    return {
        "status": "conditional-guard-save-reload-chain",
        "initialGuardRead": initial,
        "guardSave": save,
        "guardReload": reload,
        "guardRecheck": recheck,
        "interveningPotentiallyRelevantStores": intervening,
        "interveningCallAddresses": [row["instructionAddress"] for row in observer["calls"]
                                    if save["instructionAddress"] < row["instructionAddress"]
                                    < recheck["instructionAddress"]],
        "guardValueStabilityProved": False,
        "failureEdgeExcluded": False,
    }


def guard_call_effects(current, guard, bound_calls):
    """Narrow guard obligations without assuming external calls preserve memory."""
    footprint = current["subjectWriteFootprint"]
    sites = {row["callAddress"]: row.get("callStackPointer", {})
             for row in current["conditionalCallerObjectBindings"]}
    external = {row["instructionAddress"]: row for row in bound_calls}
    local = []
    pending = []
    if guard["status"] != "conditional-guard-save-reload-chain":
        return {"conditionalLocalCallCount": 0, "conditionalLocalCalls": [], "pendingCalls": [],
                "guardEffectClassificationComplete": False}
    slot = guard["guardSave"]
    start = slot["address"]["entryStackOffset"]
    stop = start + slot["widthBytes"]
    for address in guard["interveningCallAddresses"]:
        stack = sites.get(address, {})
        if footprint["stackOnlyWriteFootprint"] and stack.get("kind") == "caller-stack":
            entry = stack["entryStackOffset"]
            ranges = [[entry + row["offsetBytes"], entry + row["offsetBytes"] + row["widthBytes"]]
                      for row in footprint["stores"]]
            if all(end <= start or begin >= stop for begin, end in ranges):
                local.append({"instructionAddress": address, "callerStackWriteRanges": ranges})
                continue
        call = external.get(address, {})
        pending.append({"instructionAddress": address,
                        "symbol": call.get("symbol"), "providerDigest": call.get("providerDigest"),
                        "reason": ("provider-write-footprint-unproved" if call.get("providerBindingVerified")
                                   else "call-write-footprint-unproved")})
    return {
        "conditionalLocalCallCount": len(local), "conditionalLocalCalls": local,
        "pendingCalls": pending, "guardEffectClassificationComplete": True,
        "conditions": ["prior-normal-ABI-returns", "stack-storage-disjoint-from-loaded-ELF-data"],
        "guardValueStabilityProved": False, "failureEdgeExcluded": False,
    }


def provider_effect_groups(calls, guard_effects, entries, successors):
    """Reuse library-path evidence while retaining each caller's argument provenance."""
    pending = {row["instructionAddress"] for row in guard_effects["pendingCalls"]}
    entry_by_provider = {(row["symbol"], row["providerDigest"]): row for row in entries}
    successor_by_address = {(row["providerDigest"], row.get("entryAddress")): row
                            for row in successors if row.get("entryAddress") is not None}
    groups = {}
    for call in calls:
        if call["instructionAddress"] not in pending or not call["providerBindingVerified"]:
            continue
        key = tuple(call[name] for name in ("symbol", "requiredVersion", "providerDigest",
                                            "readOnlyFormat"))
        symbol, version, digest, fmt = key
        if key not in groups:
            entry = entry_by_provider.get((symbol, digest), {})
            edges = []
            for target in entry.get("directCallTargets", []):
                replay = successor_by_address.get((digest, target["targetAddress"]), {})
                edges.append({
                    "entryCallAddress": target["callAddress"],
                    "targetAddress": target["targetAddress"],
                    "extentStatus": target["extentStatus"],
                    "successorDecodeStatus": replay.get("status", "unresolved"),
                    "controlFrontier": replay.get("controlFrontier"),
                    "effectsProved": False,
                })
            groups[key] = {
                "symbol": symbol, "requiredVersion": version, "providerDigest": digest,
                "readOnlyFormat": fmt, "calls": [], "successorFrontiers": edges,
                "externalEffectsProved": False,
            }
        groups[key]["calls"].append({
            "instructionAddress": call["instructionAddress"],
            "argumentReadDependencies": call["argumentReadDependencies"],
            "argumentCallReturnDependencies": call["argumentCallReturnDependencies"],
        })
    return list(groups.values())

def pre_guard_external_object_obligations(observer, audit, guard, guard_effects, bound_calls):
    """Index relevant caller objects and unresolved effects on the decoded prefix."""
    cell_ranges = sorted({
        (binding["callerEntryStackOffset"],
         binding["callerEntryStackOffset"] + binding["widthBytes"])
        for site in audit["directCallSites"]
        for binding in site["exactRangeInitializationCandidates"]
    })
    save = guard.get("guardSave")
    guard_range = None
    if save is not None:
        start = save["address"]["entryStackOffset"]
        guard_range = [start, start + save["widthBytes"]]
    reads = {row["readEventId"]: row for row in observer["memory"]
             if row.get("readEventId") and row["address"]["kind"] == "caller-stack"}
    pending = {row["instructionAddress"] for row in guard_effects["pendingCalls"]}
    providers = {row["instructionAddress"]: row for row in bound_calls
                 if row["providerBindingVerified"]}
    obligations = []
    for call in observer["calls"]:
        address = call["instructionAddress"]
        if address not in pending or call["targetsFenceSubject"]:
            continue
        provider = providers.get(address, {})
        argument_reads = []
        for register, dependencies in sorted(call.get("argumentReadDependencies", {}).items()):
            for event in dependencies:
                read = reads.get(event)
                if read is None:
                    continue
                start = read["address"]["entryStackOffset"]
                argument_reads.append({
                    "argumentRegister": register, "readEventId": event,
                    "callerEntrySpRelativeRange": [start, start + read["widthBytes"]],
                })
        registers = call.get("registerValues", {})
        obligations.append({
            "instructionAddress": address, "symbol": call.get("dynamicSymbol"),
            "providerDigest": provider.get("providerDigest"),
            "knownCallerStackAddressRegisters": call.get("callerStackAddressRegisters", []),
            "unresolvedArgumentRegisters": sorted(name for name, value in registers.items()
                                                  if value.get("kind") == "unresolved"),
            "argumentStackValueReads": argument_reads,
            "missingEvidence": ["provider-binding"] if not provider else [
                "protected-object-access-and-address-escape-effects",
            ],
            "effectsProved": False,
        })
    return {
        "scope": "external-calls-on-decoded-prefix-between-guard-save-and-recheck",
        "guardSaveRange": guard_range, "candidateCellRanges": [list(row) for row in cell_ranges],
        "callerStackAddressStores": audit["callerStackAddressStores"],
        "calls": obligations, "effectsProved": False,
    }


def writeback_prerequisites(raw, current, build, ranges, loader):
    """Reconcile prior observations with this replay, without accepting approval flags."""
    from audit_fence_call_evidence import machine_region, startup_evidence
    from join_fence_callsite_evidence import provider_entry_edges, provider_successor_edges

    common = ("executableDigest", "sourceDigest", "sourceOrdering", "fenceAddress",
              "subject", "caller", "directCallerSites")
    for prior in (build, ranges):
        if any(prior.get(key) != current[key] for key in common):
            raise ValueError("prior evidence does not match the replayed fence")
    if (build.get("sourceBuildReplay", {}).get("rebuiltElfDigest") != current["executableDigest"]
            or not current["sourceBuildBindingVerified"]):
        raise ValueError("source build evidence did not replay byte-for-byte")
    audit = current["writeReadAudit"]
    for key in ("subjectWriteReadRangeRelations", "callsiteWriteReadRangeRelations"):
        if ranges["writeReadAudit"].get(key) != audit[key]:
            raise ValueError(f"prior {key} does not match current range replay")

    elf = parse(raw, include_mappings=True)
    entry = int.from_bytes(raw[24:32], "little")
    if loader["elfEntry"] != entry:
        raise ValueError("loader entry does not match the replayed ELF")
    names = {row["name"] for row in elf["staticSymbols"]
             if row["defined"] and row["type"] == 2 and row["value"] == entry and row["size"]}
    entry_region = machine_region(raw, next(iter(names))) if len(names) == 1 else {}
    startup = startup_evidence(raw, elf, entry, entry_region, loader, current["caller"])
    provider = audit["providerEvidence"]
    bound_calls = provider["callEffectObligations"]
    bound = {(row["symbol"], row["requiredVersion"], row["providerDigest"])
             for row in bound_calls if row["providerBindingVerified"]}
    definitions = []
    for row in provider["providerReadback"]:
        matching = [item for item in row.get("dynamicDefinitions", [])
                    if (row["symbol"], (item.get("version") or {}).get("name"),
                        row.get("actualDigest")) in bound]
        if matching:
            definitions.append(dict(row, dynamicDefinitions=matching))
    edges = provider_entry_edges(definitions, {symbol for symbol, _, _ in bound})
    successors = provider_successor_edges(definitions, edges)
    guard = guard_slot_evidence(current["callerObserverCandidates"])
    guard_effects = guard_call_effects(current, guard, bound_calls)
    return {
        "executableDigest": current["executableDigest"],
        "sourceDigest": current["sourceDigest"],
        "sourceAndStackEvidenceReplayed": True,
        "startupEvidence": startup,
        "guardSlotEvidence": guard,
        "guardCallEffects": guard_effects,
        "preGuardExternalObjectObligations": pre_guard_external_object_obligations(
            current["callerObserverCandidates"], audit, guard, guard_effects, bound_calls),
        "guardProviderEffectGroups": provider_effect_groups(
            bound_calls, guard_effects, edges, successors),
        "providerEntryEdges": edges,
        "providerSuccessorEdges": successors,
        "pendingCallEffects": [{
            "instructionAddress": row["instructionAddress"],
            "symbol": row["symbol"],
            "providerDigest": row["providerDigest"],
            "guardFailureEdge": row["symbol"] == "__stack_chk_fail",
            "reason": ("external-object-effects-unproved" if row["providerBindingVerified"]
                       else "provider-binding-unproved"),
        } for row in bound_calls],
        "remainingProofObligations": audit["remainingProofObligations"],
        "semanticApproval": False,
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("elf", "translation-report", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    evidence = parser.add_mutually_exclusive_group(required=True)
    evidence.add_argument("--observer-audit", type=Path)
    evidence.add_argument("--write-read-source", type=Path)
    parser.add_argument("--caller", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--bind-first", type=int, default=0)
    parser.add_argument("--replay-source-cc", help="Replay the original RV64 GCC build and compare ELF bytes")
    parser.add_argument("--loader-observation", type=Path)
    parser.add_argument("--sysroot", type=Path)
    parser.add_argument("--prior-build-inventory", type=Path)
    parser.add_argument("--prior-stack-inventory", type=Path)
    args = parser.parse_args()
    if args.bind_first < 0:
        parser.error("--bind-first must be nonnegative")
    previous = json.loads(args.observer_audit.read_text()) if args.observer_audit else None
    source = args.write_read_source.read_bytes() if args.write_read_source else None
    if args.replay_source_cc and source is None:
        parser.error("--replay-source-cc requires --write-read-source")
    if bool(args.loader_observation) != bool(args.sysroot) or (args.loader_observation and source is None):
        parser.error("--loader-observation and --sysroot require each other and --write-read-source")
    if args.prior_build_inventory or args.prior_stack_inventory:
        if not (args.prior_build_inventory and args.prior_stack_inventory
                and args.replay_source_cc and args.loader_observation):
            parser.error("prior inventory replay requires both inventories, source build replay and loader evidence")
    raw = args.elf.read_bytes()
    result = collect(raw, previous, json.loads(args.translation_report.read_text()),
                     args.caller, args.subject, args.bind_first, source=source)
    if args.replay_source_cc:
        build = replay_write_read_build(args.replay_source_cc, args.write_read_source, raw)
        if args.write_read_source.read_bytes() != source:
            raise ValueError("source changed during build replay")
        result["sourceBuildReplay"] = build
        result["sourceBuildBindingVerified"] = build["byteMatched"]
        if build["byteMatched"]:
            result["writeReadAudit"]["remainingProofObligations"].remove("source-build-binding")
    if args.loader_observation:
        from join_fence_callsite_evidence import bind_write_read_providers
        loader = json.loads(args.loader_observation.read_text())
        result["writeReadAudit"]["providerEvidence"] = bind_write_read_providers(
            raw, result, loader, args.sysroot)
    if args.prior_build_inventory:
        result["writebackPrerequisites"] = writeback_prerequisites(
            raw, result, json.loads(args.prior_build_inventory.read_text()),
            json.loads(args.prior_stack_inventory.read_text()), loader)
    atomic_json(args.output, result)
    if source is not None:
        audit = result["writeReadAudit"]
        provider_calls = audit.get("providerEvidence", {}).get("callEffectObligations", [])
        print(json.dumps({
            "providerBoundCallCount": sum(row["providerBindingVerified"] for row in provider_calls),
            "providerEffectObligationCount": len(provider_calls),
            "directCallerCount": len(audit["directCallSites"]),
            "exactRangeCandidateSiteCount": audit["exactRangeCandidateSiteCount"],
            "sourceBuildBindingVerified": result["sourceBuildBindingVerified"],
            "allDecodedSitesReplayed": result["callScopeEvidence"]["allDecodedSitesReplayed"],
            "dynamicExports": result["callScopeEvidence"]["dynamicExports"],
            "disjointCallsiteRelationCount": len(audit["callsiteWriteReadRangeRelations"]),
            "remainingProofObligations": audit["remainingProofObligations"],
            "semanticApproval": result["semanticApproval"],
        }))
        print(f"FENCE_ACCESS_INVENTORY={args.output}")
        return
    print(json.dumps({
        "fenceAddress": result["fenceAddress"],
        "directCallerCount": len(result["directCallerSites"]),
        "localPredecessorAccessCount": len(result["subjectInstructionOrderPredecessorAccesses"]),
        "localSuccessorAccessCount": len(result["subjectInstructionOrderSuccessorAccesses"]),
        "localSuccessorReadProvenance": [row for row in (result["subjectAffineAccessProvenance"] or [])
                                         if row["address"] > result["fenceAddress"] and row["opcode"] == "LOAD"],
        "selectedCallerBindingSites": result["selectedCallerBindingSites"],
        "conditionalCallerObjectBindings": result["conditionalCallerObjectBindings"],
        "callerObserverStop": result["callerObserverCandidates"]["stop"],
        "constantAddressReads": [row for row in result["callerObserverCandidates"]["memory"]
                                 if row["opcode"] == "LOAD" and row["address"]["kind"] == "constant"],
        "externalCallsWithKnownStackAddressRegisters": [
            {"instructionAddress": row["instructionAddress"], "dynamicSymbol": row["dynamicSymbol"],
             "registers": row["callerStackAddressRegisters"]}
            for row in result["callerObserverCandidates"]["calls"]
            if not row["targetsFenceSubject"] and row["callerStackAddressRegisters"]],
        "semanticApproval": result["semanticApproval"],
    }))
    print(f"FENCE_ACCESS_INVENTORY={args.output}")


if __name__ == "__main__":
    main()
