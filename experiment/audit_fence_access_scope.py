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


def collect(raw, previous, translated, caller, subject, binding_limit=0):
    image = "sha256:" + sha256(raw).hexdigest()
    if previous.get("executableDigest") != image or previous.get("semanticApproval") is not False:
        raise ValueError("ELF does not match the observer audit")
    findings = [row for row in translated["findings"]
                if row.get("sourceModelDiagnostics", {}).get("sourceFenceOrdering")]
    if len(findings) != 1:
        raise ValueError("expected one structured source fence diagnostic")
    finding = findings[0]
    order = finding["sourceModelDiagnostics"]["sourceFenceOrdering"]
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
    selected = calls[:binding_limit]
    parameter_accesses = [row for row in (access_provenance or [])
                          if row["address"] > fence and row["baseKind"] == "entry-argument"
                          and row["opcode"] in after_ops]
    prefix_audit = {}
    bindings = bind_prefix(root, selected, parameter_accesses, audit=prefix_audit)
    observer_evidence = observer_candidates(prefix_audit, parse(raw, include_mappings=True), root, body["virtualAddress"])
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
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("elf", "observer-audit", "translation-report", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--caller", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--bind-first", type=int, default=0)
    args = parser.parse_args()
    if args.bind_first < 0:
        parser.error("--bind-first must be nonnegative")
    result = collect(args.elf.read_bytes(), json.loads(args.observer_audit.read_text()),
                     json.loads(args.translation_report.read_text()), args.caller, args.subject, args.bind_first)
    atomic_json(args.output, result)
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
