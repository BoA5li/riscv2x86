"""Validate frontend analysis status before consuming compiler facts."""
import json
from pathlib import Path

SCHEMA = "riscv2x86.frontend-analysis.v1"


def validate_frontend_report(path: str | Path, *, require_current: bool = False) -> None:
    report = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(report, dict) or "frontendAnalysis" not in report:
        if require_current:
            raise ValueError("FRONTEND_ANALYSIS_METADATA_REQUIRED: rebuild the frontend")
        return

    analysis = report["frontendAnalysis"]
    if (not isinstance(analysis, dict) or analysis.get("schemaVersion") != SCHEMA
            or type(analysis.get("clangExitCode")) is not int):
        raise ValueError("FRONTEND_ANALYSIS_METADATA_INVALID")
    if analysis.get("status") != "complete" or analysis["clangExitCode"] != 0:
        raise ValueError("FRONTEND_ANALYSIS_FAILED: partial report is diagnostic only")

    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("FRONTEND_FINDINGS_INVALID")
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("FRONTEND_FINDINGS_INVALID")
        fragment = finding.get("fragment")
        if not isinstance(fragment, dict):
            continue
        for role in ("outputs", "inputs"):
            operands = fragment.get(role, [])
            if not isinstance(operands, list):
                raise ValueError("FRONTEND_OPERANDS_INVALID")
            for index, operand in enumerate(operands):
                if not isinstance(operand, dict) or not isinstance(operand.get("compilerType"), dict):
                    raise ValueError(
                        f"FRONTEND_OPERAND_TYPE_EVIDENCE_MISSING: "
                        f"{fragment.get('id', '?')} {role}[{index}]"
                    )
