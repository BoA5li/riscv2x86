from dataclasses import replace

import pytest

from riscv2x86_py import evaluation, l2_compiler_interface as interface
from riscv2x86_py import native_original_evaluation as native
from riscv2x86_py import validation_runtime_registry as registry
from riscv2x86_py.schema import AsmOperand, load_report, save_report
from riscv2x86_py.translate import _approval_digest
from riscv2x86_py.translation_attempt import save_translation_attempt_archive, terminal_attempt_from_finding
from riscv2x86_py.translation_validation import ValidationLayerResult, ValidationLevel
from riscv2x86_py.validation_status import ValidationStatus

from .l2_profile_fixtures import profile_dict
from .test_automatic_l2_authority import _attach_effect_proof
from .test_evaluation_runner import _setup


def _run(tmp_path, monkeypatch, *, proof=True, bad_replacement=False, shell_preserved=True):
    request, _, _ = _setup(tmp_path)
    finding, = load_report(request.translated_report)
    finding.fragment.outputs = [AsmOperand(constraint="=&r", exprText="out", isOutput=True)]
    finding.fragment.inputs = [AsmOperand(constraint="r", exprText="a")]
    approved_candidate = '__asm__("mov %1, %0" : "=&r"(out) : "r"(a));'
    finding.translationAttemptArtifact["candidateReplacement"] = (
        approved_candidate.replace("=&r", "=r") if bad_replacement else approved_candidate
    )
    finding.approvalArtifact = {
        "sourceModelId": "source-model", "preservationDecisionId": "decision",
        "sourceFragmentId": finding.fragment.id, "targetCatalogVersion": "test",
        "planId": "plan", "constraintsId": "constraints", "proofStatus": "approved",
        "targetEnvironmentId": "environment", "rendererId": "renderer", "rendererVersion": "1",
        "rendererContractId": "contract", "rendererRegistryId": "registry",
        "rendererRegistryVersion": "1", "shellSemanticsPreserved": shell_preserved,
        "sourceSliceDigest": _approval_digest(finding.rawSourceText),
        "replacementDigest": _approval_digest(approved_candidate),
    }
    finding.l2SemanticProfile = profile_dict(finding.fragment.id)
    finding.approvalArtifact.update(
        l2SemanticProfileIdentity=finding.l2SemanticProfile["profileIdentity"],
        l2PatternKind=finding.l2SemanticProfile["patternKind"],
    )
    if proof:
        _attach_effect_proof(finding.approvalArtifact, finding.fragment.id)
    attempt = terminal_attempt_from_finding(finding, 0)
    finding.translationAttemptArtifact = attempt.to_dict()
    save_report([finding], request.translated_report)
    save_translation_attempt_archive((attempt,), request.attempt_archive)

    calls = []

    def layer_factory(_):
        def run(*, level, **kwargs):
            calls.append(level)
            return ValidationLayerResult(level, ValidationStatus.VERIFIED, detail="fixture")
        return run

    monkeypatch.setitem(registry._BUILTIN_FACTORIES, "fixture-phase235", layer_factory)
    template = {**request.runtime_registry_template, "validators": {
        level: {"type": "fixture-phase235", "config": {}} for level in ("L0", "L1")
    }}
    template["validators"]["L2"] = interface.descriptor()
    request = replace(request, runtime_registry_template=template, translation_artifacts={})
    work = tmp_path / "evaluation"
    result = evaluation.run_evaluation(request, work_directory=work)
    assert calls == [ValidationLevel.L0, ValidationLevel.L1], result["attempts"]
    assert [command["phase"] for command in result["commands"]] == ["source-build", "target-build"]
    return result, request, work


@pytest.mark.parametrize("proof,bad_replacement,shell_preserved,status,reason", [
    (True, False, True, "verified", None),
    (False, False, True, "inconclusive", "l2.interface.proof-unavailable"),
    (True, True, True, "inconclusive", "l2.interface.approved-source-or-replacement-mismatch"),
    (True, False, False, "failed", "l2.interface.shell-not-preserved"),
])
def test_interface_only_in_formal_evaluator(
        tmp_path, monkeypatch, proof, bad_replacement, shell_preserved, status, reason):
    result, request, work = _run(tmp_path, monkeypatch, proof=proof,
        bad_replacement=bad_replacement, shell_preserved=shell_preserved)
    assert result["status"] == status
    link = result["translationEvaluationLink"]
    l2 = link["validationGroups"][1]
    assert l2["status"] == status
    assert l2["executionSampleCount"] == 0 and l2["programExecutionEvidenceIdentities"] == []
    member, = l2["memberResults"]
    assert member["requiredChecks"] == ["operand_interface", "compiler_visibility"]
    assert member["compilerInterfaceResult"]["reasonCodes"] == ([] if reason is None else [reason])
    native.check_interface_l2_records(result, request, work)


def test_readback_rejects_changed_target(tmp_path, monkeypatch):
    result, request, work = _run(tmp_path, monkeypatch)
    target = work / "candidate-staging" / "case.c"
    target.write_text(target.read_text().replace("=&r", "=r"))
    with pytest.raises(ValueError, match="ORIGINAL_INTERFACE_L2_RESULT_MISMATCH"):
        native.check_interface_l2_records(result, request, work)


def test_source_exclusion_does_not_invent_an_interface_requirement():
    report = {"findings": [{"fragment": {"id": "f"}, "translationOutcome": "keep",
                            "sourceConditionExcluded": True}]}
    row, = interface.requirements(report)["requirements"]
    assert row["disposition"] == "not_applicable"
    assert row["requiredChecks"] == []
    # A materialized candidate stays required, even without a runtime visit.
    report["findings"][0]["translationOutcome"] = "emitted"
    row, = interface.requirements(report)["requirements"]
    assert row["disposition"] == "required"
    assert row["requiredChecks"] == ["compiler_visibility"]
