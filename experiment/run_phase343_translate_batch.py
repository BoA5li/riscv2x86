#!/usr/bin/env python3
"""Translation-only runner for the frozen Phase341 corpus and Phase343 tools."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

BASELINE = "fd3b3b14c4783b7035cfcb73cbec424670db9ac4"
FRONTEND_SHA256 = "f9390f22bd178b7a91988a33417ac07e7e558f6506aef0c9d84213ecd42cea99"
SUITES = {"portable": 345, "form_probe": 45, "environment": 10}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, payload):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                         encoding="utf-8")
    temporary.replace(path)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def classify(row, directory):
    result = read(directory / "translated.json")
    archive = read(directory / "translated.json.attempts.json")
    edits = read(directory / "candidate-manifest.json")["edits"]
    attempts = {a["fragmentId"]: a for a in archive["attempts"] if a.get("fragmentId")}
    edited = {edit["attemptArtifactId"] for edit in edits}
    findings = defaultdict(list)
    for finding in result["findings"]:
        fragment = finding.get("fragment") or {}
        if fragment.get("id") in attempts:
            findings[fragment.get("enclosingFunction")].append(fragment)
    probes = []
    for probe in row["probes"]:
        matches = findings[probe["function"]]
        record = dict(probe)
        if len(matches) != 1:
            record["status"] = "inventory_unresolved"
        else:
            fragment = matches[0]
            attempt = attempts[fragment["id"]]
            staged = attempt["artifactId"] in edited
            record.update(status="staged" if staged else "not_staged",
                          fragmentId=fragment["id"], asm=fragment.get("rawAsmText"),
                          translationOutcome=attempt["translationOutcome"],
                          reasonCodes=attempt.get("reasonCodes", []))
        probes.append(record)
    counts = Counter(p["status"] for p in probes)
    if counts["inventory_unresolved"] or len(attempts) != len(probes):
        status = "inventory_check_required"
    elif counts["staged"] == len(probes):
        status = "complete_staged"
    elif counts["staged"]:
        status = "partial_staged"
    else:
        status = "no_candidate_staged"
    return status, probes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("tooling", "corpus", "frontend", "ghidra", "sysroot"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=600, help="Seconds per stage")
    parser.add_argument("--suite", choices=["all", *SUITES], default="all")
    args = parser.parse_args()
    if min(args.jobs, args.timeout) < 1:
        parser.error("--jobs and --timeout must be positive")
    tooling, corpus, frontend, ghidra, sysroot = (
        getattr(args, key).resolve() for key in ("tooling", "corpus", "frontend", "ghidra", "sysroot")
    )
    git = ["git", "-C", str(tooling)]
    commit = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    runner_path = "experiment/run_phase343_translate_batch.py"
    if (subprocess.run([*git, "merge-base", "--is-ancestor", BASELINE, commit], check=False).returncode
            or subprocess.run([*git, "diff", "--quiet", BASELINE, "--", ".",
                               f":(exclude){runner_path}"], check=False).returncode):
        parser.error("tooling must use the Phase343 baseline plus the batch runner")
    if not os.access(frontend, os.X_OK) or digest(frontend) != FRONTEND_SHA256:
        parser.error("frontend must be the validated Phase342 executable")
    if not os.access(ghidra / "support/pythonRun", os.X_OK) or not sysroot.is_dir():
        parser.error("Ghidra pythonRun or RV64 sysroot missing")

    manifest_path = corpus / "manifest.json"
    rows = read(manifest_path)["programs"]
    if Counter(row["suite"] for row in rows) != SUITES or len({r["file"] for r in rows}) != 400:
        parser.error("manifest does not describe the frozen 400-file corpus")
    for row in rows:
        path = corpus / row["file"]
        if digest(path) != row["sha256"]:
            parser.error(f"source digest mismatch: {path}")
    selected = [r for r in rows if args.suite in ("all", r["suite"])]
    output = tooling / "experiment/results"
    output.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="phase343-translate-batch-", dir=output))
    env = dict(os.environ, PYTHONPATH=str(tooling / "pytools"))
    flags = ["--target=riscv64-linux-gnu", f"--sysroot={sysroot}", "-march=rv64gc",
             "-mabi=lp64d", "-std=gnu11"]
    write(run / "configuration.json", {
        "commit": commit, "translationBaseline": BASELINE, "manifestSha256": digest(manifest_path), "frontend": str(frontend),
        "frontendSha256": FRONTEND_SHA256, "python": sys.executable, "ghidra": str(ghidra),
        "frontendFlags": flags, "suite": args.suite, "validationExecuted": False,
        "environmentCases": "translation under common frontend configuration; no environment sidecar or harness",
    })
    print(f"TRANSLATION_RUN={run}", flush=True)

    def execute(row):
        name = Path(row["file"]).stem
        directory = run / row["suite"] / name
        source_dir = directory / "source"
        source_dir.mkdir(parents=True)
        source = source_dir / f"{name}.c"
        shutil.copyfile(corpus / row["file"], source)
        raw = directory / "raw.json"
        translated = directory / "translated.json"
        stages = (
            ("frontend", [frontend, "--analysis-only", "-o", directory / "frontend-output",
                          "--src-root", source_dir, "--report-json", raw, source, "--", *flags]),
            ("translation", [sys.executable, "-m", "riscv2x86_py.cli", "--in", raw, "--out", translated,
                             "--xlen", "64", "--ghidra-install-dir", ghidra, "--skip-verify",
                             "--require-frontend-analysis"]),
            ("materialization", [sys.executable, "-m", "riscv2x86_py.candidate_apply_cli",
                                 "--source-root", source_dir, "--staging-root", directory / "candidate-staging",
                                 "--translated-report", translated, "--attempt-archive",
                                 f"{translated}.attempts.json", "--manifest-output", directory / "candidate-manifest.json"]),
        )
        record = {"case": name, "file": row["file"], "suite": row["suite"], "profile": row["profile"]}
        stage = "frontend"
        try:
            for stage, command in stages:
                with (directory / f"{stage}.log").open("w", encoding="utf-8") as log:
                    code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, cwd=tooling,
                                          env=env, timeout=args.timeout, check=False).returncode
                if code:
                    record.update(status=f"{stage}_failed", exitCode=code)
                    if stage == "frontend" and raw.is_file():
                        analysis = read(raw).get("frontendAnalysis") or {}
                        if analysis.get("status") == "failed" and analysis.get("clangExitCode") == code:
                            record.update(status="frontend_rejected", frontendAnalysis=analysis)
                    break
            else:
                status, probes = classify(row, directory)
                record.update(status=status, probes=probes)
        except subprocess.TimeoutExpired:
            record.update(status=f"{stage}_timeout")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            record.update(status=f"{stage}_artifact_error", detail=str(exc))
        record.setdefault("probes", [dict(probe, status=record["status"]) for probe in row["probes"]])
        write(directory / "result.json", record)
        return record

    def summarize(records):
        by_suite = defaultdict(Counter)
        by_instruction = defaultdict(Counter)
        for record in records:
            by_suite[record["suite"]][record["status"]] += 1
            for probe in record["probes"]:
                for instruction in set(probe["instructions"]):
                    by_instruction[(record["suite"], instruction)][probe["status"]] += 1
        return {
            "scheduledCases": len(selected), "recordedCases": len(records),
            "caseCounts": dict(Counter(record["status"] for record in records)),
            "bySuite": by_suite,
            "probeCounts": dict(Counter(p["status"] for r in records for p in r["probes"])),
            "instructionForms": [
                {"suite": suite, "instruction": op, "expectedProbesRecorded": sum(counts.values()),
                 "statuses": counts}
                for (suite, op), counts in sorted(by_instruction.items())
            ],
            "validationExecuted": False,
        }

    records = []
    with ThreadPoolExecutor(max_workers=args.jobs) as workers:
        for record in workers.map(execute, selected):
            records.append(record)
            print(f'{len(records)}/{len(selected)} {record["suite"]} {record["case"]} {record["status"]}', flush=True)
            if len(records) % 10 == 0:
                write(run / "progress.json", summarize(records))
    summary = summarize(records)
    write(run / "cases.json", records)
    write(run / "summary.json", summary)
    print(json.dumps({key: value for key, value in summary.items() if key != "instructionForms"},
                     ensure_ascii=False))
    print(f"SUMMARY={run / 'summary.json'}")


if __name__ == "__main__":
    main()
