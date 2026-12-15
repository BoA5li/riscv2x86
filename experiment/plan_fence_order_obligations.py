"""Enumerate read-order candidates and explicit coverage gaps for a bound fence."""
import argparse
import json
from pathlib import Path

from prepare_fence_context_candidate import digest
from replay_fence_proof_inputs import require, unique_index
from riscv2x86_py.requirement_staging import atomic_json


def plan(proof, calls, inventory):
    image = proof["artifactDigests"]["source_elf"]
    require(calls["executableDigest"] == inventory["executableDigest"] == image,
            "source ELF identity mismatch")
    ordering = inventory["sourceOrdering"]
    require(ordering["orderedPairs"] == [["R", "R"]]
            and ordering["scope"] == "system"
            and ordering["memoryDomain"] == "ordinary-coherent-memory",
            "expected an ordinary-memory system read fence")
    bindings = unique_index(proof["sourceCallSiteBindings"], "subjectCallAddress")
    inventory_bindings = unique_index(inventory["conditionalCallerObjectBindings"], "callAddress")
    direct_sites = inventory["directCallerSites"]
    require(bool(bindings) and len(direct_sites) == len(bindings)
            and set(direct_sites) == bindings.keys() == inventory_bindings.keys(),
            "bound call sites do not cover the decoded direct callers")
    observer = inventory["callerObserverCandidates"]
    machine_calls = unique_index(observer["calls"], "instructionAddress")
    reads = [row for row in observer["memory"] if row["opcode"] == "LOAD"]
    unique_index(reads, "readEventId")
    before = inventory["subjectInstructionOrderPredecessorAccesses"]
    after = inventory["subjectInstructionOrderSuccessorAccesses"]
    require(all(row["opcode"] == "LOAD" for row in before + after) and bool(after),
            "subject read inventory missing")
    sites = []
    for address, binding in sorted(bindings.items()):
        require(machine_calls[address]["targetsFenceSubject"] is True,
                "subject site does not identify a decoded call")
        previous_reads = [row for row in reads if row["instructionAddress"] < address]
        preceding_calls = [pc for pc in sorted(machine_calls) if pc < address]
        slots = inventory_bindings[address]["stackBindings"]
        sites.append({
            "subjectCallAddress": address,
            "consumerCallAddress": binding["instructionAddress"],
            "sourceCallOrdinal": binding["sourceCallOrdinal"],
            "conditionalStackBindings": slots,
            "precedingCallSites": preceding_calls,
            "pairs": [
                {"predecessor": predecessor, "successor": successor,
                 "targetOrderingStatus": "unverified", "observerIsolationStatus": "unverified"}
                for predecessor in previous_reads + before for successor in after
            ],
            "coverageGaps": ["effects-of-preceding-callees",
                             "other-reachable-paths-and-observers",
                             "cross-call-stack-preservation"],
        })
    return {
        "schemaVersion": "riscv2x86.fence-order-obligation-plan.v1",
        "sourceExecutableDigest": image,
        "sourceOrdering": ordering,
        "observations": proof["observedEnvironment"],
        "executionScopeStatus": "admitted-path-and-observer-contract-required",
        "readFlowAssumptions": inventory["callerObserverCandidates"]["readFlowAssumptions"],
        "callEffects": proof["unproved"]["callEffects"],
        "controlFlowFrontier": observer["frontierEvidence"],
        "providerSuccessorControlFrontiers": proof["unproved"]["providerSuccessorControlFrontiers"],
        "sites": sites,
        "targetEquivalenceStatus": "unproved",
        "semanticApproval": False,
        "publicationAllowed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("proof", "calls", "inventory"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    proof_raw, calls_raw, inventory_raw = (
        path.read_bytes() for path in (args.proof, args.calls, args.inventory)
    )
    proof, calls, inventory = map(json.loads, (proof_raw, calls_raw, inventory_raw))
    require(proof["artifactDigests"]["calls"] == digest(calls_raw)
            and calls["inputDigests"]["inventory"] == digest(inventory_raw),
            "call or inventory report identity mismatch")
    result = plan(proof, calls, inventory)
    result["inputDigests"] = {"proof": digest(proof_raw), "calls": digest(calls_raw),
                              "inventory": digest(inventory_raw)}
    if args.verify:
        require(result == json.loads(args.verify.read_bytes()), "order obligation plan changed")
        print("FENCE_ORDER_OBLIGATION_REPLAY=matched")
    else:
        atomic_json(args.output, result)
        print(f"FENCE_ORDER_OBLIGATIONS={args.output}")
    print(json.dumps({"sites": len(result["sites"]),
                      "candidateReadPairs": sum(len(row["pairs"]) for row in result["sites"]),
                      "callEffectObligations": len(result["callEffects"]),
                      "semanticApproval": result["semanticApproval"],
                      "publicationAllowed": result["publicationAllowed"]}))


if __name__ == "__main__":
    main()
