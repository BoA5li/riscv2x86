"""Run from the repository root. Default is a read-only preflight."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import phase450_full400 as prior

FOCUS = dict(case_173=5, case_181=2, case_189=2, case_204=4, case_220=4, case_227=4)
CONTROLS = {"case_046", "case_135", "case_188", "case_231", "case_140", "case_148"}
BASE = "sha256:99dee09b9d7efa24334b861a7a3828155e165621ae64160fbbd06cdd5d7788c6"


def audit(batch, before, names):
    rows = {r["caseId"]: r for r in batch["cases"]}
    prior.check(len(rows) == len(batch["cases"]) == batch["caseCount"] and set(rows) == names,
                "Missing, duplicate or unexpected results")
    errors = []
    for name, row in sorted(rows.items()):
        old = before[name]
        levels = row["programValidationLevels"]
        if name not in FOCUS and row["status"] != old["status"]:
            errors.append([name, "unexpected transition", old["status"], row["status"]])
        for level, status in old["programValidationLevels"].items():
            if status == "verified" and levels.get(level) != status:
                errors.append([name, "lost", level])
        if name not in FOCUS:
            continue
        n = FOCUS[name]
        coverage = row["l2CoverageDiagnostics"]
        fragments = coverage["fragmentCounts"]
        checks = coverage["interfaceCheckCounts"]
        print(name, row["status"], levels, fragments, checks, row.get("reasonCodes"))
        if not (row["status"] == "verified" and all(levels[k] == "verified" for k in ("L0","L1","L2"))
                and row["l2RequiredMemberCount"] == row["l2VerifiedMemberCount"] == n
                and fragments.get("static_required") == fragments.get("with_interface_result") == n
                and not fragments.get("legacy_required") and not fragments.get("with_dimension_result")
                and checks.get("verified") == checks.get("required") == 2*n
                and not checks.get("invalid")):
            errors.append([name, "static coverage incomplete"])
    return errors


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--run", choices=["pilot", "full"])
    ap.add_argument("--jobs", type=int, default=2)
    args = ap.parse_args()
    root = args.baseline.resolve()
    baseline = prior.read(root/"batch/batch-evaluation.json")
    prior.check(baseline["batchIdentity"] == BASE and args.jobs > 0, "Baseline or jobs mismatch")
    before = prior.index(baseline["cases"])
    inv = prior.inventory(root)
    files = {k: prior.digest((root/"input"/(k+".c")).read_bytes()) for k in before}
    prior.compare_inputs(inv, files)
    prior.compare_inputs(prior.inventory(prior.old), files)
    flags, _, _, _ = prior.historical_flags(root, inv)
    prior.check(prior.digest(prior.frontend.read_bytes()) ==
                "9c8f5455d68fbbc35c5f377abd74778fbd4606dda22db3e4fcfae21d80ed96eb", "Frontend mismatch")
    head = subprocess.check_output(["git","rev-parse","HEAD"], text=True).strip()
    subprocess.run(["git","diff","--quiet","HEAD","--","*.py","*.c","*.h","*.S"], check=True)
    from riscv2x86_py import l2_compiler_interface as interface
    prior.check(Path(interface.__file__).resolve().parent == prior.work/"pytools/riscv2x86_py",
                "Incorrect PYTHONPATH")
    found = set()
    for path in (root/"batch-inventory/cases").rglob("riscv2x86-evaluation.json"):
        desc = prior.read(path)
        name = desc["caseId"]
        if name not in FOCUS:
            continue
        l2 = desc["request"]["runtimeRegistryTemplate"]["validators"]["L2"]
        cfg = l2["config"]
        print(name, l2["type"], [p["providerId"] for p in cfg.get("providers", [])])
        if l2["type"] == "requirement-driven" and cfg.get("providers") and interface._automatic_catalog(cfg):
            found.add(name)
    prior.check(found == set(FOCUS), f"Inspect unexpected Phase450 routes: {set(FOCUS)-found}")
    print("PREFLIGHT PASS", head, flags)
    if not args.run:
        return 0
    names = set(before) if args.run == "full" else set(FOCUS) | CONTROLS
    results = prior.work/"experiment/results"
    results.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(dir=results, prefix="phase451-"+args.run+"-"))
    print("OUT="+str(out), flush=True)
    inp = out/"input"
    inp.mkdir()
    for name in sorted(names):
        src = name+".c"
        (inp/src).write_bytes((root/"input"/src).read_bytes())
    cmd = [sys.executable, "-u", "-m", "riscv2x86_py.automatic_batch_cli", "--input", str(inp),
           "--frontend", str(prior.frontend), "--output-directory", str(out/"batch"),
           "--jobs", str(args.jobs), "--timeout-seconds", "600", *flags]
    (out/"01-command.json").write_text(json.dumps(dict(commit=head, argv=cmd, baseline=BASE), indent=2))
    with (out/"02-batch.log").open("w") as log:
        rc = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT).returncode
    print("BATCH_EXIT_CODE", rc)
    prior.check(rc in (0,1), "Batch error, inspect 02-batch.log")
    batch = prior.read(out/"batch/batch-evaluation.json")
    programs = prior.inventory(out)["programs"]
    prior.check(len(programs) == len(names) and
                {p["caseId"]:p["sourceDigest"].removeprefix("sha256:") for p in programs}
                == {k:files[k] for k in names}, "Source identity mismatch")
    errors = audit(batch, before, names)
    summary = dict(statusCounts=batch["statusCounts"], errors=errors, allPassed=not errors,
                   batchIdentity=batch["batchIdentity"], baselineIdentity=BASE)
    (out/"acceptance.json").write_text(json.dumps(summary, indent=2))
    print(summary)
    if args.run == "full":
        prior.compare(out, baseline, files)
    return 3 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
