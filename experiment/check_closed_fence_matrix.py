"""Supplemental ordinary-memory matrix. The standard batch CLI owns all validation."""
import argparse
from itertools import product
import json
from pathlib import Path
import subprocess
import sys


def programs():
    for before, after, kind in product(("r", "w", "rw"), ("r", "w", "rw"),
                                       ("plain", "memory", "conditional")):
        name = f"observe_{before}_{after}_{kind}"
        asm = f'__asm__ volatile ("fence {before},{after}" ::: "memory");'
        if kind == "plain":
            function = f"void {name}(void) {{ {asm} }}"
            call = f"{name}();"
        elif kind == "memory":
            function = f"void {name}(unsigned *p) {{ *p += 3U; {asm} *p ^= 2U; }}"
            call = f"{name}(&value);"
        else:
            function = (f"unsigned {name}(unsigned *p, unsigned run) {{ "
                        f"if (run) {{ {asm} }} return *p + 1U; }}")
            call = f"value = {name}(&value, i & 1U);"
        source = ('extern int printf(const char *, ...);\n' + function +
                  '\nint main(void) { unsigned value = 1U; '
                  'for (unsigned i = 0; i < 4U; ++i) { ' + call +
                  ' printf("%u\\n", value); } return 0; }\n')
        yield name, before, after, source, (2 if kind == "conditional" else 4)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frontend", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = args.output.resolve()
    inputs = root / "input"
    inputs.mkdir(parents=True, exist_ok=False)
    orders = {}
    for name, before, after, source, executions in programs():
        (inputs / (name + ".c")).write_text(source, encoding="utf-8")
        orders[name] = (before, after, executions)
    out = root / "batch"
    run = subprocess.run([sys.executable, "-m", "riscv2x86_py.automatic_batch_cli",
                          "--frontend", args.frontend, "--input", str(inputs),
                          "--output-directory", str(out), "--jobs", "1",
                          "--closed-program", "--timeout-seconds", "600"])
    batch = json.loads((out / "batch-evaluation.json").read_bytes())
    records = []
    for case in batch["cases"]:
        name = case["caseId"]
        before, after, expected_count = orders[name]
        expected = [list(p) for p in product(before.upper(), after.upper())]
        extra = [list(p) for p in product("RW", repeat=2) if list(p) not in expected]
        record = dict(case=name, status=case["status"], reasons=case.get("reasonCodes"),
                      levels=case["programValidationLevels"], passed=False)
        records.append(record)
        result = json.loads((out / case["resultPath"]).read_bytes())
        if case["status"] != "verified":
            record["detail"] = result.get("detail")
            record["l3Details"] = [layer.get("detail") for a in result.get("attempts", [])
                                   for layer in (a.get("validation") or {}).get("layers", [])
                                   if layer["level"] == "L3"]
            work = (out / case["resultPath"]).parent / "work"
            record["tracePC"] = {p.parent.name: json.loads(p.read_bytes())
                                 for p in work.glob("*/trace-pc.json")}
            continue
        attempt, = result["attempts"]
        layers = attempt["validation"]["layers"]
        data = {x["level"]: json.loads(x["detail"]) for x in layers}
        scope = data["L3"]["scope"]
        report, = (out / case["resultPath"]).parent.rglob("translated_report.json")
        finding, = json.loads(report.read_bytes())["findings"]
        approval = finding["approvalArtifact"]
        counts = [data["L3"]["traces"][side]["executions"] for side in ("source", "target")]
        record["bypasses"] = [data["L3"]["traces"][s].get("bypasses") for s in ("source", "target")]
        record.update(executions=counts, expectedExecutions=expected_count,
                      legacyReason=approval.get("l2AuthorityMaterializationReasonCode"))
        record["passed"] = (
            result["status"] == "verified" and attempt["translationOutcome"] == "emitted"
            and all(record["levels"].get(k) == "verified" for k in ("L0", "L1", "L2", "L3"))
            and data["L2"]["scope"] == "compiler-and-c-interface"
            and len(case["l3BoundedFenceResults"]) == 1
            and scope == approval["orderingProofScope"]
            and scope["requiredPairs"] == expected and scope["additionalPairs"] == extra
            and counts == [expected_count, expected_count] and not record["legacyReason"])
    ok = (run.returncode == 0 and len(records) == len(orders)
          and {r["case"] for r in records} == set(orders) and all(r["passed"] for r in records))
    summary = json.dumps(dict(allPassed=ok, cases=records), indent=2)
    (root / "matrix-summary.json").write_text(summary + "\n", encoding="utf-8")
    print(summary)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
