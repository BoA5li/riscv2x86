"""Pinned scalar pilot. No modification of sources or evaluator verdicts."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

FIXED = (150, 151, 152, 153)
MATCHED = (*range(231, 241), 246)
SITES = {number: (0,) for number in (*FIXED, *MATCHED)}
CONTROLS = (46, 135, 220, 225, 154, 241, 247)
CORPUS = Path(__file__).resolve().parent / "corpus/rv64-semantic-corpus-400.zip"
DIGEST = "aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("frontend", type=Path)
    args = parser.parse_args()
    root = args.out.resolve()
    src, batch = root / "input", root / "batch"
    if batch.exists() or hashlib.sha256(CORPUS.read_bytes()).hexdigest() != DIGEST:
        raise SystemExit("Existing batch or unexpected corpus digest")
    src.mkdir(parents=True)
    expected = {}
    with zipfile.ZipFile(CORPUS) as archive:
        for number in (*SITES, *CONTROLS):
            name = f"case_{number:03d}"
            data = archive.read(f"rv64-semantic-corpus-400/seeds/{name}.c")
            (src / (name + ".c")).write_bytes(data)
            expected[name] = (number, 1 if number in FIXED else data.count(b"__asm__"))
    run = subprocess.run([sys.executable, "-m", "riscv2x86_py.automatic_batch_cli",
        "--input", str(src), "--frontend", str(args.frontend.resolve()),
        "--output-directory", str(batch), "--closed-program", "--jobs", "1", "--timeout-seconds", "600"])
    print("Batch exit", run.returncode)
    result = batch / "batch-evaluation.json"
    if not result.is_file():
        raise SystemExit("Missing batch result")
    payload = json.loads(result.read_text())
    errors, seen, checked = [], set(), 0
    for case in payload["cases"]:
        name = case["caseId"]
        if name in seen or name not in expected:
            errors.append(name + " duplicate or unexpected")
            continue
        seen.add(name)
        number, count = expected[name]
        levels = case["programValidationLevels"]
        print(name, case["status"], levels, case["reasonCodes"])
        if (case["status"] != "verified" or any(levels.get(k) != "verified" for k in ("L0", "L1", "L2"))
                or (number == 135 and levels.get("L3") != "verified")
                or case["l2RequiredMemberCount"] != count or case["l2VerifiedMemberCount"] != count):
            errors.append(name + " validation")
        report = (batch / case["resultPath"]).parent / "work/translation-work/translated_report.json"
        findings = json.loads(report.read_text())["findings"] if report.is_file() else []
        if len(findings) != count or any(f.get("translationOutcome") != "emitted" for f in findings):
            errors.append(name + " translation")
        for index in SITES.get(number, ()):
            if index >= len(findings):
                continue
            finding = findings[index]
            proof = finding.get("approvalArtifact") or {}
            print(name, index, proof.get("proofStatus"), proof.get("rendererSemanticContractId"),
                  finding.get("translationReasonCodes"))
            contract = proof.get("compilerInterfaceContract") or {}
            if (proof.get("proofStatus") != "approved" or not contract.get("complete")
                    or not proof.get("shellSemanticsPreserved") or not proof.get("architectureSemanticsPreserved")
                    or proof.get("interfaceDiagnostic")):
                errors.append(f"{name} finding {index} proof")
            if number in MATCHED or number == 153:
                for side in ("source", "target"):
                    rows = contract.get(side, [])
                    if len(rows) != 3 or [row.get("tie") for row in rows] != [None, 0, None]:
                        errors.append(f"{name} {side} tie")
            if number in FIXED:
                mapping = contract.get("localRegister") or {}
                if (mapping.get("sourceRegister") != "a4" or mapping.get("targetClass") != "general_register"
                        or mapping.get("operandIndex") != (1 if number == 150 else 0)
                        or mapping.get("sourceDigest") != "sha256:" + hashlib.sha256(
                            (src / (name + ".c")).read_bytes()).hexdigest()):
                    errors.append(name + " register mapping")
            checked += 1
    errors.extend(sorted(expected.keys() - seen))
    if run.returncode or checked != len(SITES) or payload.get("caseCount") != len(expected):
        errors.append("batch exit or coverage")
    summary = dict(allPassed=not errors, errors=errors, checkedSites=checked,
                   statusCounts=payload["statusCounts"], batchIdentity=payload["batchIdentity"])
    (root / "acceptance.json").write_text(json.dumps(summary, indent=2))
    print(summary)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
