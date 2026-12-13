import json
import os

import pytest

from riscv2x86_py import compiler_translation_ingress as ingress
from riscv2x86_py.assemble import materialize_template
from riscv2x86_py.frontend_report_admission import SCHEMA
from riscv2x86_py.schema import load_report
from .test_native_instance_binding import example


def test_translation_only_evidence_uses_compiler_immediate_and_static_owner(tmp_path):
    clang = os.environ.get("RISCV2X86_TEST_INSPECTION_CLANG")
    if not clang:
        pytest.skip("set RISCV2X86_TEST_INSPECTION_CLANG for RV64 AST inspection")
    source = tmp_path / "source.c"
    statement = '__asm__("addi %0,%1,%2" : "=r"(hi) : "r"(left), "i"(-1));'
    text = f"typedef unsigned long U; static U helper(U left) {{ U hi; {statement} return hi; }}"
    source.write_text(text)
    _, report, _ = example()
    report["frontendAnalysis"] = {"schemaVersion": SCHEMA, "status": "complete", "clangExitCode": 0}
    finding = report["findings"][0]
    fragment = finding["fragment"]
    begin, end = text.index(statement), text.index(statement) + len(statement)
    finding.update(rawSourceText=statement, rewriteBeginOffset=begin, rewriteEndOffset=end)
    fragment.update(fileName=str(source), id=f"{source}:1:{begin + 1}", enclosingFunction="helper",
                    beginOffset=begin, endOffset=end, astBeginOffset=begin, astEndOffset=end - 1,
                    rawAsmText="addi %0,%1,%2")
    fragment["inputs"][0]["constraint"] = "r"
    immediate = fragment["inputs"][1]
    immediate.update(constraint="i", exprText="-1")
    immediate["compilerType"].update(canonicalType="int", widthBits=32, alignmentBytes=4,
                                     isSigned=True, modifiableLvalue=False, expressionRepeatable=False)
    raw = tmp_path / "raw.json"
    raw.write_text(json.dumps(report))
    enriched = tmp_path / "enriched.json"
    ingress.enrich(source, raw, enriched, clang=clang,
                   flags=["--target=riscv64-linux-gnu", "-march=rv64gc", "-mabi=lp64d", "-std=gnu11"])
    joins = json.loads((tmp_path / "compiler-fragment-joins.json").read_text())["joins"]
    assert joins[0]["disposition"] == "matched", joins
    assert materialize_template(load_report(str(enriched))[0].fragment).normalized_asm == "addi x10,x11,-1"


def test_batch_preserves_failed_probe_when_sibling_is_staged(tmp_path):
    import runpy
    from pathlib import Path
    classify = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                                  "experiment/run_phase343_translate_batch.py"))["classify"]
    row = {"probes": [{"function": "first"}, {"function": "second"}]}
    report = {"findings": [
        {"fragment": {"id": "a", "enclosingFunction": "first"}},
        {"fragment": {"id": "b", "enclosingFunction": "second"},
         "verificationStatus": "failed", "verificationDetail": "missing operand authority"},
    ]}
    archive = {"attempts": [
        {"artifactId": "edit-a", "fragmentId": "a", "translationOutcome": "emitted"},
        {"artifactId": "edit-b", "fragmentId": "b", "translationOutcome": "failed"},
    ]}
    for name, payload in (
        ("translated.json", report), ("translated.json.attempts.json", archive),
        ("candidate-manifest.json", {"edits": [{"attemptArtifactId": "edit-a"}]}),
    ):
        (tmp_path / name).write_text(json.dumps(payload))
    status, probes = classify(row, tmp_path)
    assert status == "partial_staged"
    assert [p["status"] for p in probes] == ["staged", "translation_failed"]
    assert probes[1]["verificationDetail"] == "missing operand authority"
