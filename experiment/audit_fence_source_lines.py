"""Correlate audited machine calls with source lines from a verified auxiliary ELF."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from prepare_fence_context_candidate import digest
from replay_fence_proof_inputs import require
from validate_isolated_fence_candidate import run, tool_path
from riscv2x86_py.requirement_staging import atomic_json


def matching_source_calls(source, calls, locations, source_path):
    by_ordinal = {row["callOrdinal"]: row for row in calls["sourceCalls"]}
    require(len(by_ordinal) == len(calls["sourceCalls"]), "ambiguous source ordinals")
    rows = []
    for call, location in zip(calls["machineCalls"], locations, strict=True):
        match = re.fullmatch(r"(.+):([0-9]+)(?: \(discriminator [0-9]+\))?", location)
        candidates = []
        if match and Path(match[1]).resolve() == source_path:
            line = int(match[2])
            for ordinal in call["compatibleSourceCallOrdinals"]:
                start, end = by_ordinal[ordinal]["callRange"]
                require(0 <= start < end <= len(source), "source call range out of bounds")
                first = source.count(b"\n", 0, start) + 1
                last = source.count(b"\n", 0, end - 1) + 1
                if first <= line <= last:
                    candidates.append(ordinal)
        rows.append({"instructionAddress": call["instructionAddress"],
                     "debugLocation": location, "sourceOrdinalsOnLine": candidates})
    counts = Counter(row["sourceOrdinalsOnLine"][0] for row in rows if len(row["sourceOrdinalsOnLine"]) == 1)
    for row in rows:
        candidates = row["sourceOrdinalsOnLine"]
        row["uniqueSourceLineAssociation"] = len(candidates) == 1 and counts[candidates[0]] == 1
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "elf", "debug-elf", "call-audit", "calls", "proof-inputs", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--objcopy", default="riscv64-linux-gnu-objcopy")
    parser.add_argument("--addr2line", default="riscv64-linux-gnu-addr2line")
    args = parser.parse_args()
    proof = json.loads(args.proof_inputs.read_bytes())
    source_path = args.source.resolve(strict=True)
    source = source_path.read_bytes()
    image, debug = args.elf.read_bytes(), args.debug_elf.read_bytes()
    calls_raw, audit_raw = args.calls.read_bytes(), args.call_audit.read_bytes()
    calls, audit = json.loads(calls_raw), json.loads(audit_raw)
    require(digest(source) == proof["artifactDigests"]["source"]
            and digest(image) == proof["artifactDigests"]["source_elf"]
            and digest(calls_raw) == proof["artifactDigests"]["calls"]
            and digest(audit_raw) == calls["inputDigests"]["callAudit"]
            and audit["executableDigest"] == calls["executableDigest"] == digest(image),
            "source, audit or call evidence differs from bound inputs")
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        objcopy, addr2line = tool_path(args.objcopy), tool_path(args.addr2line)
        for name, data in (("original", image), ("auxiliary", debug)):
            (directory / f"{name}.elf").write_bytes(data)
            result = run([objcopy, "--strip-debug", "--remove-section=.note.gnu.build-id",
                          f"{name}.elf", f"{name}.normalized.elf"], directory, name, 60)
            require(result["returnCode"] == 0, f"{name} normalization failed")
        before = (directory / "original.normalized.elf").read_bytes()
        after = (directory / "auxiliary.normalized.elf").read_bytes()
        result = {"schemaVersion": "riscv2x86.fence-source-lines.v1",
                  "sourceDigest": digest(source), "sourceExecutableDigest": digest(image),
                  "auxiliaryDigest": digest(debug), "originalNormalizedDigest": digest(before),
                  "auxiliaryNormalizedDigest": digest(after), "normalizedElfsMatch": before == after,
                  "calls": [], "semanticApproval": False, "publicationAllowed": False}
        if before == after:
            sites = [hex(row["instructionAddress"]) for row in calls["calls"]]
            command = run([addr2line, "-e", "auxiliary.elf", *sites], directory, "positions", 60)
            require(command["returnCode"] == 0, "auxiliary source position lookup failed")
            positions = (directory / "positions.stdout").read_text().splitlines()
            result["calls"] = matching_source_calls(
                source, {"sourceCalls": audit["calls"], "machineCalls": calls["calls"]},
                positions, source_path)
    atomic_json(args.output, result)
    print(f"FENCE_SOURCE_LINE_AUDIT={args.output}")
    return 0 if result["normalizedElfsMatch"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
