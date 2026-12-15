"""Bind diagnostic fence inputs and replay their identities without approval."""
import argparse
import json
from pathlib import Path

from prepare_fence_context_candidate import digest
from riscv2x86_py.requirement_staging import atomic_json


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_index(rows, key):
    indexed = {row[key]: row for row in rows}
    require(len(indexed) == len(rows), f"duplicate {key}")
    return indexed


def bind_source_lines(lines, calls, identity):
    require(lines.get("schemaVersion") == "riscv2x86.fence-source-lines.v1"
            and lines.get("normalizedElfsMatch") is True
            and lines.get("originalNormalizedDigest")
            and lines["originalNormalizedDigest"] == lines.get("auxiliaryNormalizedDigest"),
            "source-line ELF normalization evidence missing")
    require(lines["sourceDigest"] == identity["source"]
            and lines["sourceExecutableDigest"] == identity["source_elf"],
            "source-line artifact identity mismatch")
    locations = unique_index(lines["calls"], "instructionAddress")
    machine = unique_index(calls["calls"], "instructionAddress")
    pairs = unique_index(calls["conditionalMachineCallPairs"], "consumerCallAddress")
    require(bool(machine) and locations.keys() == machine.keys() == pairs.keys(),
            "source lines, machine calls and subject pairs must cover the same sites")
    unique_index(calls["conditionalMachineCallPairs"], "subjectCallAddress")
    effects = unique_index(
        [row for row in calls["callEffectObligations"] if row["instructionAddress"] in machine],
        "instructionAddress")
    require(effects.keys() == machine.keys(), "missing per-call effect obligation")

    used = set()
    result = []
    for address, location in locations.items():
        call, pair, effect = machine[address], pairs[address], effects[address]
        candidates = location["sourceOrdinalsOnLine"]
        require(location["uniqueSourceLineAssociation"] is True and len(candidates) == 1
                and candidates[0] in call["compatibleSourceCallOrdinals"]
                and candidates[0] not in used, "ambiguous or incompatible source call ordinal")
        used.add(candidates[0])
        require(pair["subjectReturnValueProved"] is True
                and "a1" in pair["subjectReturnDependentArguments"]
                and bool(call["argumentReadEvidence"].get("a1"))
                and any(item["argumentRegister"] == "a2"
                        and any(read["readEventId"] == item["readEventId"]
                                for read in call["argumentReadEvidence"].get("a2", []))
                        for item in pair["matchingObjectReads"]),
                "incomplete return or object argument evidence")
        require(call["machineFormat"] is not None and effect["symbol"] == call["symbol"]
                and any(provider.get("providerDigest") == effect["providerDigest"]
                        and effect["providerDigest"]
                        for provider in call["observedProviderBindings"]),
                "missing format or observed provider identity")
        result.append({"instructionAddress": address, "sourceCallOrdinal": candidates[0],
                       "debugLocation": location["debugLocation"],
                       "subjectCallAddress": pair["subjectCallAddress"],
                       "symbol": call["symbol"], "machineFormat": call["machineFormat"],
                       "argumentReadEvidence": call["argumentReadEvidence"],
                       "matchingObjectReads": pair["matchingObjectReads"],
                       "providerDigest": effect["providerDigest"],
                       "remainingEffectObligations": effect["remaining"],
                       "sourceLineEvidenceDigest": identity["source_lines"],
                       "machineEvidenceDigest": identity["calls"]})
    return result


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

    source_bindings = (bind_source_lines(json.loads(files["source_lines"]), calls, identity)
                       if "source_lines" in files else None)
    return {
        "schemaVersion": "riscv2x86.fence-proof-input-bindings.v1",
        **({"sourceCallSiteBindings": source_bindings} if source_bindings is not None else {}),
        "artifactDigests": identity, "edit": edit,
        "candidatePreparationIdentity": prepared["candidatePreparationIdentity"],
        "sourceBuild": validated["sourceBuildReplay"],
        "targetBuild": validated["build"],
        "observedEnvironment": {"argv": loader["argv"], "environment": loader["environment"],
                                "bindings": loader["observedExecutableBindings"]},
        "unproved": {
            "sourceCallSites": [] if source_bindings is not None else [row["consumerCallAddress"] for row in calls["conditionalMachineCallPairs"]
                                if row["sourceCallSiteBindingProved"] is not True],
            "callEffects": calls["callEffectObligations"],
            "context": calls["remainingObligations"],
            "providerSuccessorControlFrontiers": [
                {"symbol": row["symbol"], "providerDigest": row["providerDigest"],
                 "status": row["status"],
                 "decodedControlFrontier": row.get("controlFrontier"),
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
    parser.add_argument("--source-lines", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args()
    files = {name: getattr(args, name).read_bytes() for name in names}
    if args.source_lines:
        files["source_lines"] = args.source_lines.read_bytes()
    result = bind(files)
    if args.verify:
        require(json.loads(args.verify.read_bytes()) == result, "bound evidence changed")
        print("FENCE_PROOF_INPUT_REPLAY=matched")
    else:
        atomic_json(args.output, result)
        print(f"FENCE_PROOF_INPUTS={args.output}")


if __name__ == "__main__":
    main()
