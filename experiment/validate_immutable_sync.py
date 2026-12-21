"""Exercise the six original fence fixtures twice via automatic_batch_cli.

Run only in a single-threaded environment with initially coherent, immutable
executable images, trusted startup/libc, no executable aliases, external writers,
signal handlers or runtime-generated code. No modified-code visibility claim.
"""
import argparse
import json
from pathlib import Path
import subprocess
import sys

from riscv2x86_py.immutable_sync import DOMAIN


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--frontend", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--declare-immutable-text", action="store_true", required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    drivers = root / "drivers"
    drivers.mkdir()
    (drivers / "driver.c").write_text(r"""
extern int printf(const char *, ...);
int main(void) {
    unsigned long x = 7;
    printf("%lu\n", (unsigned long)probe_0(0, 1, &x));
    printf("%lu\n", (unsigned long)probe_0(42, 0, &x));
    return 0;
}
""")
    (drivers / "case_140.harness.json").write_text(json.dumps(dict(
        schemaVersion="riscv2x86.explicit-harness.v1", sourceRelativePath="case_140.c",
        harnessPath="driver.c", inputDomainId=DOMAIN)))
    errors = []
    ordinary = {"case_" + str(i) for i in range(135, 140)}
    for enabled in (False, True):
        output = root / ("declared" if enabled else "undeclared")
        cmd = [sys.executable, "-m", "riscv2x86_py.automatic_batch_cli", "--input", str(args.input),
               "--frontend", args.frontend, "--output-directory", str(output),
               "--closed-program", "--jobs", "1", "--timeout-seconds", "600"]
        if enabled:
            cmd.extend(["--harness-directory", str(drivers)])
        result = subprocess.run(cmd, timeout=4200)
        if result.returncode != (0 if enabled else 1):
            errors.append([output.name, "exit", result.returncode])
        report = output / "batch-evaluation.json"
        if not report.is_file():
            errors.append([output.name, "missing batch report"])
            continue
        batch = json.loads(report.read_bytes())
        rows = {row["caseId"]: row for row in batch["cases"]}
        if len(batch["cases"]) != 6 or set(rows) != ordinary | {"case_140"}:
            errors.append([output.name, "unexpected corpus"])
        for name, row in rows.items():
            levels = row["programValidationLevels"]
            print(output.name, name, row["status"], levels, row["reasonCodes"])
            if name == "case_140" and not enabled:
                ok = (row["status"] == "needs_route" and "ISS_RUNTIME_CONTRACT_MISSING" in row["reasonCodes"]
                      and all(levels.get("L"+str(i)) == "not_run" for i in range(4)))
            else:
                stream = name == "case_140"
                evidence = row["l3ImmutableStreamResults" if stream else "l3BoundedFenceResults"]
                ok = (row["status"] == "verified" and row["translationOutcomes"] == ["emitted"]
                      and all(levels.get("L"+str(i)) == "verified" for i in range(4))
                      and len(evidence) == 1 and evidence[0]["executions"] == (2 if stream else 22)
                      and evidence[0]["productionAcceptanceClaimed"] is False)
                coverage = row["l3Coverage"]
                counts = coverage.get("counts", {})
                metric = "boundedImmutableStreamVerified" if stream else "boundedFenceIntentVerified"
                paths = list((output / row["resultPath"]).parent.joinpath("work").rglob("*.l3-requirements.json"))
                staged = json.loads(paths[0].read_bytes()) if len(paths) == 1 else {}
                entries = staged.get("requirements", [])
                entry = entries[0] if len(entries) == 1 else {}
                print("L3", name, entry.get("intentKind"), entry.get("eligibilityStatus"),
                      coverage.get("eligibilityCounts"), counts, coverage.get("error"))
                ok = (ok and entry.get("eligibilityStatus") == "eligible"
                      and entry.get("disposition") == "not_run"
                      and entry.get("intentKind") == "execution_mechanism"
                      and entry.get("requirementIdentity") == evidence[0]["requirementIdentity"]
                      and staged.get("manifestIdentity") == coverage.get("requirementManifestIdentity")
                      and coverage["eligibilityCounts"] == {"eligible": 1}
                      and coverage["providerInvocationCounts"] == {"automatic": 1}
                      and all(counts.get(k) == 1 for k in ("intentClassification", "eligibility",
                              "attempted", "completeExecution", metric))
                      and all(counts.get(k) == 0 for k in ("notRun", "inconclusive", "architecturalIntentVerified")))
            if not ok:
                errors.append([output.name, name])
    summary = dict(allPassed=not errors, errors=errors)
    (root / "summary.json").write_text(json.dumps(summary, indent=2))
    print(summary)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
