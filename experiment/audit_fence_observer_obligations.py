"""Join one observed callback with the static audit and report open fence obligations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from riscv2x86_py.requirement_staging import atomic_json

MARKER = "FENCE_RUNTIME_OBSERVATION="
XLEN_LIMIT = 1 << 64


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def runtime_observation(log):
    records = [line.removeprefix(MARKER) for line in log.splitlines()
               if line.startswith(MARKER)]
    if len(records) != 1:
        raise ValueError("expected exactly one runtime observation")
    return json.loads(records[0])


def stack_ranges(entry_sp, stores):
    if type(entry_sp) is not int or not 0 <= entry_sp < XLEN_LIMIT:
        raise ValueError("invalid observed entry stack pointer")
    ranges = []
    for store in stores:
        offset, width = store["entryStackOffset"], store["widthBytes"]
        if type(offset) is not int or type(width) is not int or not 0 < width <= 8:
            raise ValueError("invalid static stack store")
        start = entry_sp + offset
        end = start + width
        if not 0 <= start < end <= XLEN_LIMIT:
            raise ValueError("stack range wraps the RV64 address domain")
        ranges.append([start, end])
    return ranges


def collect(audit_bytes, log_bytes, raw):
    audit = json.loads(audit_bytes)
    runtime = runtime_observation(log_bytes.decode("utf-8"))
    image = digest(raw)
    if (audit.get("schemaVersion") != "riscv2x86.fence-call-evidence-audit.v1"
            or audit.get("semanticApproval") is not False
            or runtime.get("semanticApproval") is not False
            or audit.get("executableDigest") != image
            or runtime.get("executableDigest") != image):
        raise ValueError("audit, observation and ELF do not identify the same diagnostic scope")
    call = audit["initializationFirstCall"]
    callback = audit["initializationCallbackReturn"]
    if (call["status"] != "conditional-file-slot-target"
            or callback["status"] != "conditional-constant-callback-return"
            or call["fileTargetAddress"] != callback["entryAddress"]):
        raise ValueError("matching static callback evidence is required")

    ranges = stack_ranges(runtime["entrySp"], call["stackStores"])
    slot = call["slotAddress"]
    if type(slot) is not int or not 0 <= slot <= XLEN_LIMIT - 8:
        raise ValueError("invalid static callback slot")
    disjoint = all(end <= slot or start >= slot + 8 for start, end in ranges)
    target = call["fileTargetAddress"]
    if (ranges != runtime.get("stackWriteRangesFromStaticOffsets")
            or runtime.get("stackWritesDisjointFromSlot") is not disjoint
            or not disjoint
            or runtime.get("slotAndRegisterMatchFileTarget") is not True
            or runtime.get("liveSlotValue") != target or runtime.get("targetRegisterValue") != target
            or runtime.get("callbackEntryAndReturnObserved") is not True):
        raise ValueError("runtime slot, target, return or stack evidence did not match")

    return {
        "schemaVersion": "riscv2x86.fence-observer-obligation-audit.v1",
        "executableDigest": image, "staticAuditDigest": digest(audit_bytes),
        "runtimeLogDigest": digest(log_bytes),
        "observedRun": {"slotAddress": slot, "targetAddress": target,
                        "returnAddress": callback["returnAddress"],
                        "stackWriteRangesFromStaticOffsets": ranges,
                        "stackDisjointFromSlot": disjoint},
        "remainingObligations": {
            "callbackPathAllRuns": "slot-stability-and-stack-isolation-proof-required",
            "externalCallEffects": "provider-bound-observer-relevant-effect-proof-required",
            "fenceAccessScope": "predecessor-and-successor-memory-accesses-and-observers-required",
            "target": "contextual-equivalence-and-publication-proof-required",
        },
        "observationScope": "one-recorded-debugger-run",
        "semanticApproval": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("audit", "gdb-log", "elf", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    result = collect(args.audit.read_bytes(), args.gdb_log.read_bytes(), args.elf.read_bytes())
    atomic_json(args.output, result)
    print(json.dumps({key: result[key] for key in
          ("observationScope", "observedRun", "remainingObligations", "semanticApproval")}))
    print(f"FENCE_OBSERVER_AUDIT={args.output}")


if __name__ == "__main__":
    main()
