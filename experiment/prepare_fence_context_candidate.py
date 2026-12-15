"""Prepare a diagnostic fence candidate and enumerate its approval obligations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from audit_fence_access_scope import collect
from riscv2x86_py.requirement_staging import atomic_json


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def prepare(inventory, *, translation_digest, observer_digest):
    ordering = inventory["sourceOrdering"]
    pairs = {tuple(pair) for pair in ordering["orderedPairs"]}
    if (pairs != {("R", "R")} or ordering["memoryDomain"] != "ordinary-coherent-memory"
            or ordering["scope"] != "system" or ordering["compilerOrdering"] is not True):
        raise ValueError("candidate preparation requires a system ordinary-memory read fence")
    sites = set(inventory["directCallerSites"])
    bindings = inventory["conditionalCallerObjectBindings"]
    obligations = inventory["callerOrderingObligations"]
    if (not sites or len(bindings) != len(sites) or len(obligations) != len(sites)
            or {row["callAddress"] for row in bindings} != sites
            or {row["callAddress"] for row in obligations} != sites
            or any(row["status"] != "conditional-caller-stack-binding" for row in bindings)):
        raise ValueError("complete conditional bindings for the decoded direct caller sites are required")

    audit = inventory["callerObserverCandidates"]
    reads = [row for row in audit["memory"] if row["opcode"] == "LOAD"]
    read_ids = {row["readEventId"] for row in reads}
    if len(read_ids) != len(reads):
        raise ValueError("duplicate read event identifier")
    external = [call for call in audit["calls"] if not call["targetsFenceSubject"]]
    frontier = audit["frontierEvidence"] or {}
    references = {event for call in audit["calls"]
                  for events in call["argumentReadDependencies"].values() for event in events}
    references.update(event for events in frontier.get("inputReadDependencies", []) for event in events)
    if not references <= read_ids:
        raise ValueError("unresolved read dependency")

    conditions = {
        "executionScope": {
            "status": "unproved",
            "required": "Bind source and target builds, loader, entry paths and declared observers.",
        },
        "stackIsolation": {
            "status": "conditional",
            "assumptions": audit["readFlowAssumptions"],
            "required": "Prove object lifetime, alias boundaries and preservation of relevant stack bytes across calls.",
        },
        "externalEffects": {
            "status": "unproved",
            "calls": external,
            "required": "Bind actual providers and prove relevant effects, including output and memory effects.",
        },
        "controlFlow": {
            "status": "unproved",
            "frontier": frontier,
            "required": "Prove branch feasibility and account for all reachable successor effects.",
        },
        "orderedAccessEquivalence": {
            "status": "unproved",
            "siteObligations": obligations,
            "unassociatedReadEventIds": sorted(read_ids - references),
            "required": "Compare observable read order under both memory models, including across calls and sites.",
        },
        "compilerInterface": {
            "status": "unproved",
            "required": "Verify original asm shell and exact edit range, preserve volatile and memory clobber, and check the compiled interface.",
        },
        "publication": {
            "status": "blocked",
            "required": "Bind verified source, edit and target artifacts before enabling normal pipeline application.",
        },
    }
    report = {
        "schemaVersion": "riscv2x86.fence-context-candidate-preparation.v1",
        "sourceExecutableDigest": inventory["executableDigest"],
        "translationReportDigest": translation_digest,
        "observerAuditDigest": observer_digest,
        "fenceAddress": inventory["fenceAddress"],
        "sourceOrdering": ordering,
        "candidate": {
            "targetISA": "x86-64",
            "statement": '__asm__ __volatile__ ("" ::: "memory");',
            "hardwareFencePairsEmitted": [],
            "compilerMemoryClobber": True,
            "volatile": True,
            "scope": "isolated-contextual-candidate",
        },
        "approvalConditions": conditions,
        "semanticApproval": False,
        "publicationAllowed": False,
    }
    report["candidatePreparationIdentity"] = digest(
        json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    )
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("elf", "observer-audit", "translation-report", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--caller", required=True)
    parser.add_argument("--subject", required=True)
    args = parser.parse_args()
    observer = args.observer_audit.read_bytes()
    translated = args.translation_report.read_bytes()
    inventory = collect(args.elf.read_bytes(), json.loads(observer), json.loads(translated),
                        args.caller, args.subject, binding_limit=None)
    report = prepare(inventory, translation_digest=digest(translated), observer_digest=digest(observer))
    atomic_json(args.output, report)
    print(json.dumps({
        "candidatePreparationIdentity": report["candidatePreparationIdentity"],
        "approvalConditions": {key: item["status"] for key, item in report["approvalConditions"].items()},
        "semanticApproval": report["semanticApproval"],
        "publicationAllowed": report["publicationAllowed"],
    }))
    print(f"FENCE_CANDIDATE_PREPARATION={args.output}")


if __name__ == "__main__":
    main()
