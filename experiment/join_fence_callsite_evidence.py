"""Join diagnostic RV64 call-site evidence and report open proof obligations."""
import argparse
import json
from pathlib import Path

from audit_fence_access_scope import mapped_read_evidence
from audit_fence_call_evidence import integer_format
from prepare_fence_context_candidate import digest
from riscv2x86_py.native_elf_runtime import parse
from riscv2x86_py.requirement_staging import atomic_json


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
                     "compatibleSourceCallOrdinals": sorted(row["callOrdinal"] for row in source_candidates),
                     "observedProviderBindings": bindings, "remainingObligations": gaps})
    return {"schemaVersion": "riscv2x86.fence-callsite-evidence-join.v1",
            "executableDigest": image, "calls": rows,
            "controlFlowFrontier": observer["frontierEvidence"],
            "readFlowAssumptions": observer["readFlowAssumptions"],
            "remainingObligations": ["reachable-path-and-stack-guard-effects",
                                     "observer-bound-read-order-equivalence"],
            "semanticApproval": False, "publicationAllowed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("elf", "inventory", "call-audit", "loader-observation", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    paths = (args.inventory, args.call_audit, args.loader_observation)
    inputs = [path.read_bytes() for path in paths]
    report = join(args.elf.read_bytes(), *(json.loads(data) for data in inputs))
    report["inputDigests"] = dict(zip(("inventory", "callAudit", "loaderObservation"),
                                      map(digest, inputs)))
    atomic_json(args.output, report)
    print(f"FENCE_CALLSITE_JOIN={args.output}")


if __name__ == "__main__":
    main()
