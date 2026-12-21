#!/usr/bin/env python3
"""Translation and optional closed-program validation runner for the frozen Phase341 corpus with compiler evidence."""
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
    failed_fragments = set()
    for finding in result["findings"]:
        fragment = finding.get("fragment") or {}
        if fragment.get("id") in attempts:
            findings[fragment.get("enclosingFunction")].append((fragment, finding))
            if finding.get("verificationStatus") == "failed":
                failed_fragments.add(fragment["id"])
    probes = []
    for probe in row["probes"]:
        matches = findings[probe["function"]]
        record = dict(probe)
        if len(matches) != 1:
            record["status"] = "inventory_unresolved"
        else:
            fragment, finding = matches[0]
            attempt = attempts[fragment["id"]]
            staged = attempt["artifactId"] in edited
            failed = fragment["id"] in failed_fragments or attempt["translationOutcome"] == "failed"
            record.update(status="staged" if staged else "translation_failed" if failed else "not_staged",
                          fragmentId=fragment["id"], asm=fragment.get("rawAsmText"),
                          translationOutcome=attempt["translationOutcome"],
                          reasonCodes=attempt.get("reasonCodes", []))
            if not staged and attempt["translationOutcome"] == "unsupported":
                obligations = [
                    plan for plan in finding.get("translationPlanAttempts", [])
                    if (plan.get("details") or {}).get("fenceCandidateDisposition") == "proof-required"
                ]
                if obligations:
                    record["fenceCandidateObligations"] = obligations
                    # Keep historical diagnostics but never queue under-covering
                    # or unavailable contracts for extra-order equivalence.
                    record["fenceContextObligations"] = [
                        {"candidateIndex": index,
                         "additionalPairs": json.loads(plan["details"]["contextProofPairs"])}
                        for index, plan in enumerate(obligations)
                        if plan["details"].get("fenceOrderDecision") == "context-proof-required"
                    ]
            if failed:
                record["verificationDetail"] = finding.get("verificationDetail")
                record["compilerFragmentJoin"] = fragment.get("compilerFragmentJoin")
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
    parser.add_argument("--clang", default="clang-10", help="RV64 AST inspection compiler")
    parser.add_argument("--retry-from", type=Path, help="Prior batch directory; select translation_failed cases")
    parser.add_argument("--case", action="append", default=[], help="Select a corpus case by name. May be repeated.")
    parser.add_argument("--assume-ordinary-wb-scalar-order", action="store_true")
    parser.add_argument("--assume-ordinary-wb-read-order", action="store_true")
    parser.add_argument("--closed-program", action="store_true",
                        help="Allow execution of trusted standalone programs with private WB memory, "
                             "trusted libc and no asynchronous observers; evaluate scoped approvals")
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
    if subprocess.run([*git, "merge-base", "--is-ancestor", BASELINE, commit], check=False).returncode:
        parser.error("tooling must descend from the Phase343 baseline")
    if subprocess.run([*git, "diff", "--quiet", "HEAD", "--", "pytools", "src", "include",
                       "experiment/run_phase343_translate_batch.py"], check=False).returncode:
        parser.error("commit tooling changes before recording experimental results")
    clang = shutil.which(args.clang)
    if not clang:
        parser.error(f"compiler inspection tool not found: {args.clang}")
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
    if args.retry_from:
        previous = args.retry_from.resolve()
        if read(previous / "configuration.json").get("manifestSha256") != digest(manifest_path):
            parser.error("retry source manifest differs from current corpus")
        prior_cases = read(previous / "cases.json")
        files = {r["file"] for r in prior_cases if r["status"] == "translation_failed"}
        selected = [row for row in selected if row["file"] in files]
    if args.case:
        requested = set(args.case)
        available = {Path(row["file"]).stem for row in selected}
        if requested - available:
            parser.error(f"cases outside the selected inventory: {sorted(requested - available)}")
        selected = [row for row in selected if Path(row["file"]).stem in requested]
    if not selected:
        parser.error("no cases selected")
    output = tooling / "experiment/results"
    output.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="phase345-translate-batch-", dir=output))
    env = dict(os.environ, PYTHONPATH=str(tooling / "pytools"))
    if args.closed_program:
        sys.path.insert(0, str(tooling / "pytools"))
        from riscv2x86_py.closed_program import approved
    flags = ["--target=riscv64-linux-gnu", f"--sysroot={sysroot}", "-march=rv64gc",
             "-mabi=lp64d", "-std=gnu11"]
    write(run / "configuration.json", {
        "commit": commit, "translationBaseline": BASELINE, "manifestSha256": digest(manifest_path), "frontend": str(frontend),
        "frontendSha256": FRONTEND_SHA256, "python": sys.executable, "ghidra": str(ghidra),
        "frontendFlags": flags, "inspectionCompiler": clang,
        "inspectionCompilerSha256": digest(Path(clang)),
        "suite": args.suite, "selectedCases": sorted(set(args.case)), "retryFrom": str(args.retry_from.resolve()) if args.retry_from else None,
        "closedProgram": args.closed_program,
        "assumeOrdinaryWbReadOrder": args.assume_ordinary_wb_read_order,
        "assumeOrdinaryWbScalarOrder": args.assume_ordinary_wb_scalar_order,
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
        enriched = directory / "compiler-report.json"
        translated = directory / "translated.json"
        archive = directory / "translated.json.attempts.json"
        stages = (
            ("frontend", [frontend, "--analysis-only", "-o", directory / "frontend-output",
                          "--src-root", source_dir, "--report-json", raw, source, "--", *flags]),
            ("compiler_evidence", [sys.executable, "-m", "riscv2x86_py.compiler_translation_ingress",
                                   "--source", source, "--raw", raw, "--output", enriched,
                                   "--clang", clang, "--", *flags]),
            ("translation", [sys.executable, "-m", "riscv2x86_py.cli", "--in", enriched, "--out", translated,
                             "--xlen", "64", "--ghidra-install-dir", ghidra, "--skip-verify",
                             "--require-frontend-analysis",
                             *(["--closed-program-source", source, "--fence-clang", clang,
                                "--fence-sysroot", sysroot] if args.closed_program else []),
                             *(["--assume-ordinary-wb-read-order"]
                               if args.assume_ordinary_wb_read_order else []),
                             *(["--assume-ordinary-wb-scalar-order"]
                               if args.assume_ordinary_wb_scalar_order else [])]),
            ("materialization", [sys.executable, "-m", "riscv2x86_py.candidate_apply_cli",
                                 "--source-root", source_dir, "--staging-root", directory / "candidate-staging",
                                 "--translated-report", translated, "--attempt-archive",
                                 archive, "--manifest-output", directory / "candidate-manifest.json"]),
        )
        record = {"case": name, "file": row["file"], "suite": row["suite"], "profile": row["profile"]}
        stage = "frontend"
        try:
            for stage, command in stages:
                if stage == "materialization" and args.closed_program and approved(translated):
                    stage = "evaluation"
                    command = [sys.executable, "-m", "riscv2x86_py.closed_program",
                               "--evaluate", source, directory, clang, sysroot]
                with (directory / f"{stage}.log").open("w", encoding="utf-8") as log:
                    code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, cwd=tooling,
                                          env=env, timeout=args.timeout, check=False).returncode
                if (stage == "translation" and code == 1 and translated.is_file() and archive.is_file()
                        and not (directory / "translated.json.pipeline-failure.json").exists()
                        and any(f.get("verificationStatus") == "failed"
                                for f in read(translated).get("findings", []))):
                    # candidate_apply_cli still validates the report and the sealed archive.
                    record["translationExitCode"] = code
                    continue
                if stage == "evaluation" and not code:
                    evaluation = read(directory / "evaluation-result.json")
                    record["evaluation"] = evaluation
                    record["validationExecuted"] = any(
                        (a.get("validation") or {}).get("layers") for a in evaluation["attempts"])
                    shutil.copyfile(directory / "evaluation/candidate-artifact-manifest.json",
                                    directory / "candidate-manifest.json")
                    (directory / "candidate-staging").symlink_to("evaluation/candidate-staging",
                                                                target_is_directory=True)
                if code:
                    record.update(status=f"{stage}_failed", exitCode=code)
                    if stage == "frontend" and raw.is_file():
                        analysis = read(raw).get("frontendAnalysis") or {}
                        if analysis.get("status") == "failed" and analysis.get("clangExitCode") == code:
                            record.update(status="frontend_rejected", frontendAnalysis=analysis)
                    break
            else:
                status, probes = classify(row, directory)
                if record.get("translationExitCode") and status == "no_candidate_staged":
                    status = "translation_failed"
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
            "validationExecuted": any(r.get("validationExecuted") for r in records),
            "evaluationCounts": dict(Counter(
                r.get("evaluation", {}).get("status", "not_run") for r in records)),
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
