"""Replay Phase408 observations against the actual ELF and provider bytes."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from audit_fence_access_scope import mapped_read_evidence
from join_fence_callsite_evidence import provider_entry_edges, provider_successor_edges
from observe_fence_write_objects import IMAGES, LIBC, LOADER, QEMU, SITES, SUCCESSOR_SITES, digest
from riscv2x86_py.native_elf_runtime import parse
from riscv2x86_py.requirement_staging import atomic_json
from riscv2x86_py.program_machine_transfers import executable_window
from riscv2x86_py.program_machine_inventory import mapped_entry_diagnostics


def object_range(elf, start, width):
    mapped = mapped_read_evidence(elf, start, width)
    symbols = elf["staticSymbols"] + elf["dynamicSymbols"]
    return {
        "range": [start, start + width],
        "loadSegments": mapped["loadSegments"],
        "sections": [row["name"] for row in mapped["sections"]],
        "coveringSymbols": sorted({row["name"] for row in symbols
                                   if row["defined"] and row["size"] > 0
                                   and row["value"] <= start
                                   and start + width <= row["value"] + row["size"]}),
    }


def verify_samples(observation):
    sites = observation["sites"]
    expected = dict(SITES)
    if set(sites) & {hex(site) for site in SUCCESSOR_SITES}:
        expected.update(SUCCESSOR_SITES)
    if set(sites) != {hex(site) for site in expected}:
        raise ValueError("observation does not cover the indexed debugger sites")
    for site, (_, kind) in expected.items():
        row = sites[hex(site)]
        counts = [sample["count"] for sample in row["samples"]]
        if (row["kind"] != kind or type(row["hits"]) is not int or row["hits"] < 0
                or any(type(count) is not int or count <= 0 for count in counts)
                or sum(counts) != row["hits"]):
            raise ValueError("inconsistent debugger sample counts")
    return sites


def decimal_ranges(samples):
    results = []
    for sample in samples:
        end, span = sample["endFromSp"], sample["frameSpan"]
        if end - span != sample["endFromFrameBase"]:
            raise ValueError("inconsistent debugger stack coordinates")
        results.append({
            "count": sample["count"], "radix": sample["radix"],
            "frameSpan": span, "observedBufferEndFromSp": end,
            "decimalWriteRangeFromSp": [end - 20, end] if sample["radix"] == 10 else None,
            "withinObservedFrame": sample["radix"] == 10 and 20 <= end <= span,
        })
    return results


def runtime_buffer(sample, bias, lifecycle=None):
    # Phase408 records can still be replayed without the new runtime coordinates.
    if "dataAddress" not in sample:
        return None
    start, length = sample["dataAddress"], sample["length"]
    if not 0 <= start < 2**64 or not 0 <= length <= 2**64 - start:
        raise ValueError("invalid guest buffer range")
    if ("dataFromLibc" in sample and start - bias != sample["dataFromLibc"]
            or "streamFromLibc" in sample
            and sample["streamAddress"] - bias != sample["streamFromLibc"]):
        raise ValueError("inconsistent guest and provider-relative addresses")
    end = start + length
    stdout_bounds = None
    if "stdoutBufferBase" in sample:
        stdout_bounds = [sample["stdoutBufferBase"], sample["stdoutBufferEnd"]]
    update_count = sample.get("bufferUpdateCount")
    bounds_match = None
    if lifecycle is not None and stdout_bounds and lifecycle["watchpointsRequested"]:
        updates = lifecycle["updates"]
        if type(update_count) is not int or not 0 <= update_count <= len(updates):
            raise ValueError("invalid stdout buffer observation sequence")
        latest = updates[update_count - 1]["bounds"] if update_count else lifecycle["initialBounds"]
        bounds_match = latest == stdout_bounds
    return {
        "bufferUpdateCount": update_count,
        "matchesLastObservedBufferBounds": bounds_match,
        "guestRange": [start, end],
        "streamAddress": sample["streamAddress"],
        "mainReturnObserved": sample["mainReturnObserved"],
        "mainEntrySp": sample["mainEntrySp"],
        "currentSp": sample["currentSp"],
        "observedStdoutBufferBounds": stdout_bounds,
        "observedStdoutWriteBounds": (
            [sample["stdoutWriteBase"], sample["stdoutWritePointer"]] if stdout_bounds else None
        ),
        "withinObservedStdoutBuffer": (
            stdout_bounds[0] != 0 and stdout_bounds[0] <= start < end <= stdout_bounds[1]
            if stdout_bounds else None
        ),
        "debuggerMappingText": sample["debuggerMappingText"],
        "guestMappingVerified": False,
    }


def callback_successors(raw, providers, entries):
    decoded = provider_successor_edges(providers, entries)
    by_name = {(entry["providerDigest"], entry["symbol"]): entry for entry in decoded}
    result = []
    internal_entries = {}
    for entry in entries:
        for call in entry.get("directCallTargets", []):
            address = call["targetAddress"]
            definitions = call["dynamicDefinitions"]
            resolved = by_name.get((entry["providerDigest"], definitions[0]["name"])) if definitions else None
            if resolved and resolved.get("entryAddress") != address:
                resolved = None
            if not definitions and address not in internal_entries:
                try:
                    internal_entries[address] = mapped_entry_diagnostics(raw, address)
                except ValueError as exc:
                    internal_entries[address] = {"status": "internal-entry-unresolved",
                                                 "detail": str(exc), "effectsProved": False}
            window = executable_window(raw, address)
            result.append({
                "providerDigest": entry["providerDigest"],
                "caller": entry["symbol"],
                "callAddress": call["callAddress"],
                "targetAddress": address,
                "dynamicDefinitions": definitions,
                "targetEntry": resolved,
                "internalEntryDiagnostics": internal_entries.get(address),
                "executableBytePrefixHex": window.hex() if window else None,
                "functionExtentVerified": False,
                "effectsProved": False,
            })
    return result


def project_successor_footprints(targets, successors, observations=None):
    """Anchor modeled callee stack ranges to observed callback-entry coordinates."""
    projections = []
    for target in targets:
        entry = target.get("entry")
        buffer = target.get("runtimeBuffer")
        if entry is None or buffer is None:
            continue
        sites = {}
        for site in entry.get("controlFrontier", {}).get("callSites", []):
            sites.setdefault(site["node"][0], []).append(site)
        for successor in successors:
            if (successor["caller"], successor["providerDigest"]) != (entry["symbol"], entry["providerDigest"]):
                continue
            address = successor["callAddress"]
            matched = sites.get(address, [])
            delta = matched[0]["entrySpOffset"] if len(matched) == 1 else None
            successor_entry = successor["targetEntry"] or successor["internalEntryDiagnostics"] or {}
            diagnostics = successor_entry.get("conditionalEcallReturnDiagnostics", {})
            footprints = diagnostics.get("controlFlow", {}).get("diagnosticMemoryFootprints", [])
            samples = (observations or {}).get(hex(address), {}).get("samples", [])
            matching = [sample for sample in samples
                        if sample["streamAddress"] == buffer["streamAddress"]
                        and sample["mainReturnObserved"] is buffer["mainReturnObserved"]]
            # Only associate an observed call with an unambiguous callback snapshot.
            # The dispatch itself must have been observed exactly once.
            if len(targets) != 1 or target["count"] != 1:
                matching = []
            for sample in matching or [None]:
                base = (sample["callSp"] if sample is not None else
                        buffer["currentSp"] + delta if type(delta) is int else None)
                observed = buffer["guestRange"]
                ranges = []
                for row in footprints:
                    interval = row["entrySpRelativeRange"]
                    projected = [base + value for value in interval] if base is not None and interval else None
                    if projected and not 0 <= projected[0] < projected[1] <= 2**64:
                        projected = None
                    disjoint = (projected[1] <= observed[0] or observed[1] <= projected[0]
                                if projected is not None and observed[0] < observed[1] else None)
                    ranges.append({**row, "projectedGuestRange": projected,
                                   "disjointFromObservedFlushInput": disjoint})
                observed_args_within = None
                if sample is not None:
                    data, length = sample["dataAddress"], sample["length"]
                    observed_args_within = length >= 0 and observed[0] <= data <= data + length <= observed[1]
                projections.append({
                    "callbackSite": target["site"], "callAddress": address,
                    "targetAddress": successor["targetAddress"],
                    "observedCallbackEntrySp": buffer["currentSp"],
                    "modeledCallSpOffset": delta, "conditionalCalleeEntrySp": base,
                    "observedCallArguments": sample,
                    "observedCallInputWithinFlushInput": observed_args_within,
                    "observedFlushInput": observed, "memoryOperations": ranges,
                    "successorCallObserved": sample is not None, "effectsProved": False,
                    "scope": ("conditional-footprints-from-observed-successor-call" if sample is not None
                              else "conditional-projection-from-observed-callback-entry"),
                })
    return projections


def audit(report_path, executable, provider, decode_successors=False):
    report = json.loads(report_path.read_bytes())
    identities = report["artifactDigests"]
    image, library = digest(executable), digest(provider)
    if (report["schemaVersion"] != "riscv2x86.fence-write-object-observation.v1"
            or report["observationScope"] != "one-recorded-debugger-run"
            or report["semanticApproval"] is not False
            or report["effectsProved"] is not False
            or identities != {"elf": image, "libc": library, "qemu": QEMU, "loader": LOADER}
            or image not in IMAGES or library != LIBC):
        raise ValueError("observation does not match the supplied artifacts and profile")

    log = report_path.with_name("gdb.log")
    if (digest(log) != report["debuggerLogDigest"]
            or digest(report_path.with_name("observe.gdb")) != report["debuggerScriptDigest"]):
        raise ValueError("debugger evidence digest mismatch")
    prefix = "FENCE_WRITE_OBJECTS="
    summaries = [json.loads(line[len(prefix):])
                 for line in log.read_text(errors="replace").splitlines() if line.startswith(prefix)]
    observation = report["observation"]
    if summaries != [observation]:
        raise ValueError("observation differs from original debugger summary")
    sites = verify_samples(observation)
    raw = provider.read_bytes()
    if sha256(raw).hexdigest() != library:
        raise ValueError("provider changed before readback")
    elf = parse(raw, include_mappings=True)
    bias = observation["libcBias"]
    lifecycle = observation.get("stdoutBufferLifecycle")
    flush = []
    for sample in sites["0x5b684"]["samples"]:
        stream = object_range(elf, sample["streamFromLibc"], 1)
        data = (object_range(elf, sample["dataFromLibc"], sample["length"])
                if sample["length"] > 0 else None)
        flush.append({"streamPointer": stream, "flushInput": data,
                      "length": sample["length"], "count": sample["count"],
                      "runtimeBuffer": runtime_buffer(sample, bias, lifecycle)})

    targets = []
    provider_rows = {}
    entries = {}
    for site in ("0x5b6d2", "0x5b722"):
        for sample in sites[site]["samples"]:
            address = sample["targetFromLibc"]
            symbols = [row for row in elf["dynamicSymbols"]
                       if row["defined"] and row["type"] == 2 and row["size"] > 0
                       and row["value"] == address]
            target = {"site": site, "target": address, "count": sample["count"],
                      "symbolDefinitions": sorted({row["name"] for row in symbols}),
                      "entry": None, "effectsProved": False,
                      "runtimeBuffer": runtime_buffer(sample, bias, lifecycle)}
            names = {row["name"] for row in symbols}
            if len(names) == 1:
                name, = names
                if address not in entries:
                    provider_rows[address] = {
                        "status": "observed-provider-bytes-verified", "symbol": name,
                        "providerPath": str(provider), "actualDigest": "sha256:" + library,
                        "dynamicDefinitions": symbols,
                    }
                    entries[address], = provider_entry_edges([provider_rows[address]], {name})
                target["entry"] = entries[address]
            targets.append(target)
    successors = callback_successors(raw, provider_rows.values(), entries.values()) if decode_successors else None
    return {
        "schemaVersion": "riscv2x86.fence-write-object-readback.v1",
        "executableDigest": image, "providerDigest": library,
        "observationReportDigest": digest(report_path),
        "decimalRanges": decimal_ranges(sites["0x3f23a"]["samples"]),
        "alternatePathHits": sites["0x3f282"]["hits"],
        "flushObjects": flush, "callbackTargets": targets,
        "stdoutBufferLifecycle": lifecycle,
        "directCallbackSuccessors": successors,
        "successorCallObservations": {
            hex(address): sites[hex(address)]
            for address in SUCCESSOR_SITES if hex(address) in sites
        },
        "successorFootprintProjections": (
            project_successor_footprints(targets, successors, sites) if successors is not None else None
        ),
        "effectsProved": False, "unobservedPathsExcluded": False, "semanticApproval": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("observation", "elf", "provider", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--decode-successors", action="store_true")
    args = parser.parse_args()
    result = audit(args.observation, args.elf, args.provider, args.decode_successors)
    atomic_json(args.output, result)
    print(f"FENCE_WRITE_OBJECT_READBACK={args.output}")


if __name__ == "__main__":
    main()
