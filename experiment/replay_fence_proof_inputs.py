"""Bind diagnostic fence inputs and replay their identities without approval."""
import argparse
import json
from pathlib import Path

from prepare_fence_context_candidate import digest
from riscv2x86_py.requirement_staging import atomic_json


def require(condition, message):
    if not condition:
        raise ValueError(message)


def bind(files):
    identity = {key: digest(data) for key, data in files.items()}
    prepared, validated, calls, loader = (
        json.loads(files[key]) for key in ("preparation", "validation", "calls", "loader")
    )
    image = identity["source_elf"]
    require(prepared["sourceExecutableDigest"] == validated["sourceExecutableDigest"]
            == calls["executableDigest"] == image, "source ELF identity mismatch")
    require(calls["inputDigests"]["loaderObservation"] == identity["loader"],
            "loader observation identity mismatch")
    require(loader["artifactDigests"].get(loader["executable"]) == image,
            "observed image identity mismatch")
    require(prepared["candidatePreparationIdentity"] == validated["candidatePreparationIdentity"],
            "candidate preparation identity mismatch")
    require(validated["sourceDigest"] == identity["source"]
            and validated["targetSourceDigest"] == identity["target_source"]
            and validated["targetExecutableDigest"] == identity["target_elf"],
            "validation artifact identity mismatch")
    require(validated["sourceToExecutableBuildBindingVerified"] is True
            and validated["sourceBuildReplay"]["rebuiltExecutableDigest"] == image,
            "source build replay evidence missing")

    source = files["source"]
    edit = validated["edit"]
    start, end = edit["beginOffset"], edit["endOffset"]
    require(0 <= start < end <= len(source), "invalid edit range")
    original = source[start:end]
    require(digest(original) == edit["sourceSliceDigest"], "source slice identity mismatch")
    replacement = prepared["candidate"]["statement"].encode("utf-8")
    if not original.rstrip().endswith(b";"):
        require(source[end:].lstrip().startswith(b";"), "missing source statement terminator")
        replacement = replacement.removesuffix(b";")
    require(digest(replacement) == edit["replacementDigest"]
            and source[:start] + replacement + source[end:] == files["target_source"],
            "target source does not replay the candidate edit")

    return {
        "schemaVersion": "riscv2x86.fence-proof-input-bindings.v1",
        "artifactDigests": identity, "edit": edit,
        "candidatePreparationIdentity": prepared["candidatePreparationIdentity"],
        "sourceBuild": validated["sourceBuildReplay"],
        "targetBuild": validated["build"],
        "observedEnvironment": {"argv": loader["argv"], "environment": loader["environment"],
                                "bindings": loader["observedExecutableBindings"]},
        "unproved": {
            "sourceCallSites": [row["consumerCallAddress"] for row in calls["conditionalMachineCallPairs"]
                                if row["sourceCallSiteBindingProved"] is not True],
            "callEffects": calls["callEffectObligations"],
            "context": calls["remainingObligations"],
            "providerSuccessorControlFrontiers": [
                {"symbol": row["symbol"], "providerDigest": row["providerDigest"],
                 "status": row["status"],
                 "indirectTransfers": [op for op in row.get("controlOperations", [])
                                       if op["opcode"] in {"CALLIND", "BRANCHIND"}],
                 "effectsProved": False}
                for row in calls.get("providerSuccessorEdges", [])
            ],
            "executionScope": "all admitted paths and observers require a verified contract",
            "equivalence": "read-order equivalence verifier required",
        },
        "semanticApproval": False,
        "publicationAllowed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ("source", "source_elf", "target_source", "target_elf",
             "preparation", "validation", "calls", "loader")
    for name in names:
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    result = bind({name: getattr(args, name).read_bytes() for name in names})
    if args.verify:
        require(json.loads(args.verify.read_bytes()) == result, "bound evidence changed")
        print("FENCE_PROOF_INPUT_REPLAY=matched")
    else:
        atomic_json(args.output, result)
        print(f"FENCE_PROOF_INPUTS={args.output}")


if __name__ == "__main__":
    main()
