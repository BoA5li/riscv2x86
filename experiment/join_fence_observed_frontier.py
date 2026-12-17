"""Relate a supplied debugger observation to the fence provider's static frontier."""
import argparse
import json
from hashlib import sha256
from pathlib import Path

from riscv2x86_py.native_elf_runtime import parse
from riscv2x86_py.requirement_staging import atomic_json


def digest(raw):
    return "sha256:" + sha256(raw).hexdigest()


def parse_events(raw):
    events = {}
    for line in raw.decode().splitlines():
        if not line.startswith("FENCE_EVENT="):
            continue
        row = json.loads(line.removeprefix("FENCE_EVENT="))
        kind = row["kind"]
        if kind in events:
            raise ValueError(f"duplicate observation event: {kind}")
        events[kind] = row
    if set(events) != {"init", "libc", "guard", "summary"}:
        raise ValueError("expected initialization, libc binding, guard and summary events")
    return events


def join(inventory, executable, provider, event_bytes):
    image = digest(executable)
    prereq = inventory["writebackPrerequisites"]
    if inventory["executableDigest"] != image or prereq["executableDigest"] != image:
        raise ValueError("inventory does not match the supplied executable")
    lib_digest = digest(provider)
    groups = prereq["guardProviderEffectGroups"]
    if not groups or any(g["providerDigest"] != lib_digest for g in groups):
        raise ValueError("effect groups do not match the supplied provider")
    events = parse_events(event_bytes)
    initialization = prereq["startupEvidence"]["initializationFirstCall"]
    observed_init = events["init"]
    if (int(observed_init["slot"], 0) != initialization["slotAddress"]
            or int(observed_init["slotValue"], 0) != initialization["fileTargetAddress"]
            or int(observed_init["actualTarget"], 0) != initialization["fileTargetAddress"]):
        raise ValueError("observed callback differs from the indexed ELF slot")

    entry = {r["entryAddress"] for r in prereq["providerEntryEdges"]
             if r["symbol"] == "printf" and r["providerDigest"] == lib_digest
             and r["status"] == "decoded-entry-transfers"}
    libc = events["libc"]
    if entry != {int(libc["printfAddress"], 0) - int(libc["bias"], 0)}:
        raise ValueError("observed libc bias and printf entry disagree with static evidence")
    segments = parse(provider, include_mappings=True)["loadSegments"]
    summary = events["summary"]
    hits = {int(site, 0): count for site, count in summary["hits"].items()}
    if any(type(count) is not int or count < 1 for count in hits.values()):
        raise ValueError("invalid debugger hit counts")
    targets = {int(site, 0): [int(target, 0) for target in values]
               for site, values in summary["targetOffsets"].items()}
    if any(site not in hits or not values or any(
            not any(s["flags"] & 1 and s["address"] <= target < s["address"] + s["fileSize"]
                    for s in segments) for target in values)
           for site, values in targets.items()):
        raise ValueError("observed target is not in executable provider bytes")

    static_sites = {}
    for group in groups:
        for edge in group["successorFrontiers"]:
            frontier = edge.get("controlFrontier") or {}
            for field in ("reachedIndirectTransfers", "indirectTransfersBeyondReplayedGraph"):
                for row in frontier.get(field, []):
                    static_sites.setdefault(row["instructionAddress"], set()).add(field)
    if set(targets) - static_sites.keys():
        raise ValueError("observed target site is outside the indexed successor frontier")
    return {
        "schemaVersion": "riscv2x86.fence-observed-frontier.v1",
        "executableDigest": image, "providerDigest": lib_digest,
        "suppliedObservationDigest": digest(event_bytes),
        "observationScope": "operator-supplied-single-debugger-run",
        "observedInitialization": observed_init,
        "guardComparisonEqualObserved": events["guard"]["equal"] is True,
        "frontier": [{
            "site": hex(site), "staticCategories": sorted(categories),
            "observedHits": hits.get(site, 0),
            "observedProviderOffsets": [hex(value) for value in targets.get(site, [])],
            "unobservedPathsExcluded": False,
        } for site, categories in sorted(static_sites.items())],
        "effectsProved": False, "semanticApproval": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("inventory", "elf", "provider", "events", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    result = join(json.loads(args.inventory.read_bytes()), args.elf.read_bytes(),
                  args.provider.read_bytes(), args.events.read_bytes())
    atomic_json(args.output, result)
    print(json.dumps({
        "observedSites": [row for row in result["frontier"] if row["observedHits"]],
        "guardComparisonEqualObserved": result["guardComparisonEqualObserved"],
        "semanticApproval": result["semanticApproval"],
    }))
    print(f"FENCE_OBSERVED_FRONTIER={args.output}")


if __name__ == "__main__":
    main()
