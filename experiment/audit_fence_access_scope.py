"""Collect a byte-bound fence access inventory without granting equivalence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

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
    access_provenance = trace(body, fence)
    calls = sorted({row["instructionAddress"] for row in root["controlOperations"]
                    if row["opcode"] == "CALL" and len(row["inputs"]) == 1
                    and row["inputs"][0].get("space") == "ram"
                    and row["inputs"][0]["offset"] == body["virtualAddress"]})
    selected = calls[:binding_limit]
    parameter_accesses = [row for row in (access_provenance or [])
                          if row["address"] > fence and row["baseKind"] == "entry-argument"
                          and row["opcode"] in after_ops]
    bindings = bind_prefix(root, selected, parameter_accesses)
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
        "subjectAffineAccessProvenance": access_provenance,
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
        "semanticApproval": result["semanticApproval"],
    }))
    print(f"FENCE_ACCESS_INVENTORY={args.output}")


if __name__ == "__main__":
    main()
