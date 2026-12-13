import json
import sys

import pytest

from riscv2x86_py.frontend_report_admission import SCHEMA, validate_frontend_report


@pytest.mark.parametrize(("analysis", "operand", "error"), [
    (None, {}, "FRONTEND_ANALYSIS_METADATA_REQUIRED"),
    ({"status": "failed", "clangExitCode": 1}, {}, "FRONTEND_ANALYSIS_FAILED"),
    ({"status": "complete", "clangExitCode": 1}, {}, "FRONTEND_ANALYSIS_FAILED"),
    ({"status": "complete", "clangExitCode": False}, {}, "FRONTEND_ANALYSIS_METADATA_INVALID"),
    ({"status": "complete", "clangExitCode": 0}, {"constraint": "r"}, "FRONTEND_OPERAND_TYPE_EVIDENCE_MISSING"),
    ({"status": "complete", "clangExitCode": 0}, {"constraint": "r", "compilerType": {}}, None),
])
def test_report_admission(tmp_path, analysis, operand, error):
    report = {"findings": [{"fragment": {"id": "example", "inputs": [operand]}}]}
    if analysis is not None:
        report["frontendAnalysis"] = {"schemaVersion": SCHEMA, **analysis}
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    if error is None:
        validate_frontend_report(path, require_current=True)
    else:
        with pytest.raises(ValueError, match=error):
            validate_frontend_report(path, require_current=True)


def test_cli_rejects_failed_report_before_lifting(tmp_path, monkeypatch):
    from riscv2x86_py import cli

    path = tmp_path / "report.json"
    path.write_text(json.dumps({
        "frontendAnalysis": {"schemaVersion": SCHEMA, "status": "failed", "clangExitCode": 1},
        "findings": [],
    }))
    out = tmp_path / "translated.json"
    monkeypatch.setattr(sys, "argv", ["tool", "--in", str(path), "--out", str(out), "--skip-verify"])
    monkeypatch.setattr(cli, "load_riscv_register_resolver_via_pythonrun",
                        lambda **_: pytest.fail("Ghidra must not run for a rejected report"))
    assert cli.main() == 2
    assert not out.exists()


def test_real_frontend_reports_success_and_partial_status(tmp_path):
    import os
    import subprocess

    frontend = os.environ.get("RISCV2X86_TEST_FRONTEND")
    if not frontend:
        pytest.skip("set RISCV2X86_TEST_FRONTEND to the rebuilt frontend")
    source = tmp_path / "input.c"
    report = tmp_path / "frontend.json"
    command = [frontend, "--analysis-only", "-o", str(tmp_path / "unused"),
               "--src-root", str(tmp_path), "--report-json", str(report), str(source),
               "--", "--target=riscv64-linux-gnu", "-march=rv64gc", "-std=gnu11"]
    valid = 'unsigned long f(unsigned long a) { unsigned long b; __asm__("addi %0,%1,1" : "=r"(b) : "r"(a)); return b; }\n'
    source.write_text(valid)
    result = subprocess.run(command, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    validate_frontend_report(report, require_current=True)
    findings = json.loads(report.read_text())["findings"]
    outputs = [operand for finding in findings
               for operand in (finding.get("fragment") or {}).get("outputs", [])]
    assert len(outputs) == 1 and outputs[0]["compilerType"]["isInteger"] is True

    report.unlink()
    source.write_text(valid + 'void g(void) { long x; __asm__("" : "=~"(x)); }\n')
    result = subprocess.run(command, text=True, capture_output=True)
    assert result.returncode != 0
    with pytest.raises(ValueError, match="FRONTEND_ANALYSIS_FAILED"):
        validate_frontend_report(report, require_current=True)
