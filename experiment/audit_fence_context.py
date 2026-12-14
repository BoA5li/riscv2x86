"""Collect call and build prerequisites for directional fence equivalence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from riscv2x86_py.compiler_call_dependencies import acquire
from riscv2x86_py.compiler_call_inventory import closure
from riscv2x86_py.compiler_local_object_uses import audit_local_object_uses
from riscv2x86_py.requirement_staging import atomic_json


def audit(run, cases, entry):
    config_path = run / "configuration.json"
    configuration_bytes = config_path.read_bytes()
    config = json.loads(configuration_bytes)
    clang = Path(config["inspectionCompiler"])
    if sha256(clang.read_bytes()).hexdigest() != config["inspectionCompilerSha256"]:
        raise ValueError("inspection compiler differs from the recorded run")
    flags = config["frontendFlags"]
    if flags.count("--target=riscv64-linux-gnu") != 1:
        raise ValueError("expected the recorded RV64 GNU/Linux inspection target")
    arguments = [flag for flag in flags if flag != "--target=riscv64-linux-gnu"]

    inventory = json.loads((run / "cases.json").read_text())
    records = []
    for case in cases:
        rows = [row for row in inventory if row["case"] == case]
        if len(rows) != 1:
            raise ValueError(f"expected exactly one batch record for {case}")
        directory = run / rows[0]["suite"] / case
        source = directory / "source" / Path(rows[0]["file"]).name
        joins = json.loads((directory / "compiler-fragment-joins.json").read_text())
        if joins["flags"] != flags:
            raise ValueError(f"frontend flag mismatch for {case}")
        evidence = acquire(source, clang=str(clang), target="riscv64",
                           compile_args=arguments, include_ast=True)
        ast = evidence.pop("ast")
        calls = evidence["inventory"]
        if calls["sourceDigest"] != joins["sourceDigest"]:
            raise ValueError(f"source digest mismatch for {case}")
        roots = [fn for fn in calls["functions"] if fn["symbol"]["name"] == entry]
        if len(roots) > 1:
            raise ValueError(f"ambiguous proposed entry for {case}")
        call_closure = closure(calls, roots[0]["functionIdentity"]) if roots else None
        object_uses = audit_local_object_uses(ast, calls, call_closure) if call_closure else None
        blockers = [
            "linked-executable-and-entry-closure-unproven",
            "observer-and-memory-object-closure-unproven",
        ]
        if call_closure is None:
            blockers.append("proposed-source-entry-missing")
        elif not call_closure["staticCallTargetsResolved"]:
            blockers.append("static-call-closure-incomplete")
        records.append({
            "case": case,
            "source": str(source),
            "compilerEvidence": evidence,
            "sourceCallClosure": call_closure,
            "localObjectUses": object_uses,
            "blockers": blockers,
        })

    return {
        "schemaVersion": "riscv2x86.fence-context-audit.v1",
        "batchConfigurationDigest": "sha256:" + sha256(configuration_bytes).hexdigest(),
        "proposedEntry": entry,
        "cases": records,
        "semanticApproval": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--entry", required=True, help="proposed source entry symbol")
    parser.add_argument("--case", action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.run.resolve(strict=True), args.case, args.entry)
    atomic_json(args.output, result)
    for record in result["cases"]:
        call_closure = record["sourceCallClosure"] or {}
        uses = (record["localObjectUses"] or {}).get("directLocalAddressArguments", [])
        print(json.dumps({
            "case": record["case"],
            "localAddressArguments": len(uses),
            "directReadMatches": sum(item["matchesDirectReadPattern"] for item in uses),
            "callBlockers": call_closure.get("unresolvedPrerequisites", []),
            "blockers": record["blockers"],
        }))
    print(f"FENCE_CONTEXT_AUDIT={args.output}")


if __name__ == "__main__":
    main()
