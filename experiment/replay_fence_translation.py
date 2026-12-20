"""Re-run translation and candidate staging on saved Phase343 compiler reports."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from run_phase343_translate_batch import classify, digest, read, write


def replay(repo, old, dest, config, row, ghidra):
    source = old / "source" / Path(row["file"]).name
    report = old / "compiler-report.json"
    joins = old / "compiler-fragment-joins.json"
    hashes = {p: digest(p) for p in (source, report, joins)}
    findings = read(report)["findings"]
    if (not findings or read(joins)["sourceDigest"] != "sha256:" + hashes[source]
            or any(f.get("sourceDigest") and f["sourceDigest"] not in
                   (hashes[source], "sha256:" + hashes[source]) for f in findings)):
        raise ValueError("missing or mismatched compiler-report source digest")
    translated = dest / "translated.json"
    attempts = dest / "translated.json.attempts.json"
    commands = [
        ("translation", ["riscv2x86_py.cli", "--in", report, "--out", translated,
                         "--xlen", "64", "--ghidra-install-dir", ghidra,
                         "--skip-verify", "--require-frontend-analysis"]),
        ("materialization", ["riscv2x86_py.candidate_apply_cli",
                             "--source-root", old / "source", "--staging-root", dest / "candidate-staging",
                             "--translated-report", translated, "--attempt-archive", attempts,
                             "--manifest-output", dest / "candidate-manifest.json"]),
    ]
    for key, flag in (("assumeOrdinaryWbReadOrder", "--assume-ordinary-wb-read-order"),
                      ("assumeOrdinaryWbScalarOrder", "--assume-ordinary-wb-scalar-order")):
        if config.get(key, False) is True:
            commands[0][1].append(flag)
    for stage, command in commands:
        with (dest / (stage + ".log")).open("w") as log:
            subprocess.run([sys.executable, "-m", *command], cwd=repo,
                           env=dict(os.environ, PYTHONPATH=str(repo / "pytools")),
                           stdout=log, stderr=subprocess.STDOUT, timeout=600, check=True)
    if any(digest(p) != h for p, h in hashes.items()):
        raise ValueError("replay inputs changed")
    status, probes = classify(row, dest)
    return dict(status=status, probes=probes, sourceSha256=hashes[source],
                compilerReportSha256=hashes[report], previousStatus=row["status"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prior", type=Path)
    parser.add_argument("cases", nargs="+")
    parser.add_argument("--ghidra", type=Path)
    args = parser.parse_args()
    prior = args.prior.resolve()
    repo = Path(__file__).resolve().parents[1]
    config = read(prior / "configuration.json")
    ghidra = (args.ghidra or Path(config["ghidra"])).resolve()
    if not os.access(ghidra / "support/pythonRun", os.X_OK):
        parser.error("missing Ghidra support/pythonRun (use --ghidra)")
    output = repo / "experiment/results"
    output.mkdir(exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="fence-replay-", dir=output))
    print("REPLAY_DIR=" + str(run), flush=True)
    failed = False
    for name in dict.fromkeys(args.cases):
        if Path(name).name != name or name in (".", "..", ""):
            parser.error("expected a portable case name")
        old = prior / "portable" / name
        dest = run / name
        dest.mkdir()
        try:
            row = read(old / "result.json")
            if row["case"] != name or Path(row["file"]).stem != name:
                raise ValueError("case mismatch")
            result = replay(repo, old, dest, config, row, ghidra)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
            failed = True
            result = dict(status="replay_error", error=str(exc))
        result.update(case=name, frontendReplayed=False, validationExecuted=False,
                      prior=str(old), commit=subprocess.check_output(
                          ["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip())
        write(dest / "result.json", result)
        print(name, result["status"], result.get("error", ""))
        for probe in result.get("probes", []):
            for plan in probe.get("fenceCandidateObligations", []):
                details = plan["details"]
                print(details.get("fenceOrderDecision"), "missing:", details.get("uncoveredPairs"),
                      "context:", details.get("contextProofPairs"))
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
