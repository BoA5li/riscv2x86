"""Finite L1 receipts exercise the original observer and checker.

Host fixtures replace only compiler ingress and the QEMU launcher. They do not
prove GMP semantics, guest image binding or complete machine ABI.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import program_l1_execution as l1
from riscv2x86_py.program_validation_obligations import project_assessment
from riscv2x86_py.translation_validation import ValidationLevel, ProgramArtifact
from riscv2x86_py.verification_session import session
from .test_native_captured_deployment import captured
from .test_native_project_evaluation import toy_project


def finite_pair():
    spec = {'projectEvaluationIdentity': 'scope', 'cases': [
        {'caseId': 'a', 'expectedExitCodes': [0]},
        {'caseId': 'b', 'expectedExitCodes': [0]}]}
    rows = [{'caseIndex': i, 'case': case, 'sourceReturnCode': 0,
             'targetReturnCode': 0, 'sourceFailureReason': None,
             'targetFailureReason': None, 'mismatches': []}
            for i, case in enumerate(spec['cases'])]
    return spec, {'schemaVersion': l1.OBSERVATION_SCHEMA, 'caseIndices': [0, 1],
                  'cases': rows, 'loaderListFailed': False}


def test_complete_finite_comparison_does_not_claim_program_equivalence():
    spec, observed = finite_pair()
    value = l1.assess(spec, observed)
    assert value['status'] == 'verified' and value['allDeclaredCasesCompared']
    assert not value['programEquivalenceProved'] and not value['semanticApproval']
    assert not value['naturalRunImageIdentityVerified']
    assert value['validComparisonCaseIndices'] == [0, 1]


def test_admissible_counterexample_survives_unrelated_timeout():
    spec, observed = finite_pair()
    observed['cases'][0]['mismatches'] = ['stdout']
    observed['cases'][1].update(sourceFailureReason='TIMEOUT', sourceReturnCode=124,
                                mismatches=['exit'])
    value = l1.assess(spec, observed)
    assert value['status'] == 'failed'
    assert value['counterexamples'] == [{'caseIndex': 0, 'mismatches': ['stdout']}]
    assert value['unavailableCaseIndices'] == [1]


@pytest.mark.parametrize('kind', ['TIMEOUT', 'LOG_BUDGET_EXCEEDED', 'exit-domain', 'loader'])
def test_invalid_execution_cannot_supply_a_counterexample_or_a_pass(kind):
    spec, observed = finite_pair()
    row = observed['cases'][0]; row['mismatches'] = ['stdout']
    if kind == 'exit-domain': row['sourceReturnCode'] = 9
    elif kind == 'loader': observed['loaderListFailed'] = True
    else: row['sourceFailureReason'] = kind
    value = l1.assess(spec, observed)
    assert value['status'] == 'inconclusive' and not value['counterexamples']


def test_partial_diagnostic_is_not_complete_finite_l1():
    spec, observed = finite_pair()
    observed['cases'] = observed['cases'][:1]; observed['caseIndices'] = [0]
    value = l1.assess(spec, observed)
    assert value['status'] == 'inconclusive' and value['missingCaseIndices'] == [1]


@pytest.mark.parametrize('change', ['duplicate', 'foreign', 'missing-row', 'case-swap'])
def test_case_accounting_rejects(change):
    spec, observed = finite_pair()
    if change == 'duplicate': observed['caseIndices'] = [0, 0]
    elif change == 'foreign': observed['caseIndices'] = [0, 2]
    elif change == 'missing-row': observed['cases'].pop()
    else: observed['cases'][0]['case'] = spec['cases'][1]
    with pytest.raises(ValueError): l1.assess(spec, observed)


@pytest.fixture
def executed(toy_project, monkeypatch):
    root, _, spec, programs = toy_project
    from riscv2x86_py import native_experiment_driver as driver
    execute = driver.command
    monkeypatch.setattr(driver, 'command', lambda argv, *args:
        execute(argv[3:] if argv[:2] == ['/usr/bin/env', '-L'] else argv, *args))
    layer = project.factory({'specPath': str(root / 'project.json'),
        'workDirectory': str(root / 'l1'), 'level': 'L1'})(
            level=ValidationLevel.L1, source_program_artifact=programs['source'],
            target_program_artifact=programs['target'])
    return root, spec, programs, layer, json.loads(layer.detail)


def test_original_l1_automatically_checks_and_consumes_execution_receipt(executed):
    root, _, _, layer, detail = executed
    value = l1.check(root / 'l1/l1-execution.json')
    bounded = detail['obligationAssessment']['claimConsumption']['finiteL1']
    assert value['finiteComparison'] == bounded
    assert bounded['status'] == 'verified'
    assert layer.status.value == 'inconclusive'
    assert all(r['missingProofFacts'] for r in detail['obligationAssessment']['obligations'])
    assert detail['projectEvidence']['l1Execution'] == d.snapshot(root / 'l1/l1-execution.json')


@pytest.mark.parametrize('relative', ['case-000000/source/stdout.log',
    'case-000000/target/execution.json', 'loader-list-source/stderr.log'])
def test_changed_execution_dependency_rejects(executed, relative):
    root, _, _, _, _ = executed
    path = root / 'l1' / relative
    with session():
        l1.check(root / 'l1/l1-execution.json')
        path.write_bytes(path.read_bytes() + b' ')
        with pytest.raises(ValueError): l1.check(root / 'l1/l1-execution.json')


def test_caller_observation_cannot_override_checked_execution(executed):
    _, spec, _, _, detail = executed
    observed = deepcopy(detail['observations'])
    observed['mismatches'] = ['forged']
    with pytest.raises(ValueError, match='L1_OBSERVATION_MISMATCH'):
        project_assessment(spec, observed, project_evidence=detail['projectEvidence'])


def test_execution_receipt_is_cache_independent(executed):
    root, _, _, _, _ = executed
    with session(): cached = l1.check(root / 'l1/l1-execution.json')
    with session(0): uncached = l1.check(root / 'l1/l1-execution.json')
    assert cached == uncached


def test_mixed_case_counterexample_reaches_formal_status(executed):
    root, spec, _, _, detail = executed
    # Re-run the original observer on two declared cases, retaining a controlled
    # command record failure in one case and a completed mismatch in the other.
    from riscv2x86_py import program_checked_evidence as evidence
    spec['cases'] = [dict(spec['cases'][0], caseId='first'),
                     dict(spec['cases'][0], caseId='second')]
    project.write(root / 'project.json', spec)
    programs = {side: ProgramArtifact(
        side, row['program']['path'], 'executable', row['program']['digest'])
        for side, row in ((side, d.read(detail['projectEvidence']['builds'][side]['path']))
                          for side in ('source', 'target'))}
    directory = root / 'mixed'; directory.mkdir()
    project.observe(spec, programs['source'], programs['target'], directory)
    (directory / 'case-000000/source/stdout.log').write_bytes(b'different')
    file = directory / 'case-000001/source/execution.json'
    row = d.read(file); row.update(returnCode=124, failureReason='TIMEOUT'); project.write(file, row)
    refs = evidence.references(root / 'project.json',
        {side: project.build_record(programs[side], spec, side) for side in programs})
    refs['l1Execution'] = l1.acquire(root / 'project.json', refs['builds'], directory)
    observed = project.rederive_observations(spec, programs['source'], programs['target'], directory)
    assessment = project_assessment(spec, observed, project_evidence=refs)
    assert assessment['l1Status'] == 'failed'
    assert assessment['boundedProcessObservableStatus'] == 'observed-mismatch'
