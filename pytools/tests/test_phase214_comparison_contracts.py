"""Actual project request producer feeds original formal/scoped L2 dispatch.

Compiler/native-input ingress is fixture-owned, as in toy_project. These tests
do not grant a program proof. Provider stubs return explicit non-execution;
the original resolver, aggregator, request generation and policy adapter run.
"""
from copy import deepcopy
from dataclasses import asdict
import json
from pathlib import Path
import sys

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_project_evaluation as p
from riscv2x86_py import native_project_l2 as l2
from riscv2x86_py import native_project_comparison as comparisons
from riscv2x86_py import native_original_evaluation as bridge
from riscv2x86_py import native_original_applicability as app
from riscv2x86_py import native_scoped_l2 as scoped
from riscv2x86_py import evaluation
from riscv2x86_py.validation_runtime_registry import (
    validation_runtime_registry_from_dict, VALIDATION_RUNTIME_REGISTRY_SCHEMA)
from riscv2x86_py.translation_validation import ValidationLevel, ValidationLayerResult
from riscv2x86_py.validation_status import ValidationStatus
from riscv2x86_py.l1_differential import ARCHITECTURAL_COMPARISON_POLICY
from riscv2x86_py.l2_evidence_closure import provider_precondition_detail
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured
from .test_l2_requirement_driven_registry import _manifest, _artifact
from .test_phase213_scoped_acquisition import blocked


@pytest.fixture
def generated(toy_project, monkeypatch):
    root, _, spec, programs = toy_project
    seed_manifest = root / 'seed-requirements.json'
    _, report = _manifest(seed_manifest)
    report_value = d.read(report); report_value['functions'] = []
    p.write(report, report_value)
    run = d.read(spec['run']['path'])
    translated = d.read(run['translation']['path'])
    translated.update(report=d.snapshot(report), attemptArchive={'path': str(root / 'unused-archive.json')})
    p.write(run['translation']['path'], translated)
    run['translation'] = d.snapshot(run['translation']['path'])
    run_path = spec['run']['path']; p.write(run_path, run)
    spec['run'] = d.snapshot(run_path)
    spec['profiles']['source']['compile']['flags'] += ['-march=rv64gc', '-mabi=lp64d']
    spec['python'] = d.snapshot(sys.executable)
    spec_path = root / 'project.json'; p.write(spec_path, spec)
    monkeypatch.setattr(p.route, 'check_run', lambda path: d.read(path))
    app_path = root / 'app.json'; p.write(app_path, {'project': d.snapshot(spec_path)})
    monkeypatch.setattr(app, 'check', lambda path: d.read(path))
    api_request = root / 'entry-request.json'; p.write(api_request, {'fixture': 'compiler-domain-ingress-owned'})
    # Only upstream compiler/domain extraction is fixture-owned. In particular,
    # the REAL producer's process policy below must never be replaced in tests.
    def entry(spec_path, request_path, applicability_path, manifest, resolved):
        cfg = {'schemaVersion': 'riscv2x86.auto-l2-operand-runner.v1',
            'translatedReport': str(report), 'functions': [],
            'workDirectory': str(root / 'l2-work'), 'replayDirectory': str(root / 'l2-replay'),
            'typedProjectEntry': {'specPath': str(Path(spec_path).resolve()),
                'requestPath': str(request_path), 'applicabilityPath': str(applicability_path)}}
        return l2.registry_descriptor(cfg, ['fragment:1'], manifest, report, resolved)
    monkeypatch.setattr(l2, 'entry_descriptor', entry)
    path = p.request(spec_path, root / 'contracts', app_path, api_entry_request=api_request)
    request = evaluation.load_evaluation_request(path)
    cfg = evaluation._replace(request.runtime_registry_template['validators']['L2']['config'],
        {'FRAGMENT_ID': 'fragment:1', 'REPLAY_DIR': str(root / 'replay'), 'ATTEMPT_ID': 'attempt'})
    return root, request, cfg, programs


def runners(calls):
    def factory(config):
        def run(**kwargs):
            calls.append(kwargs['comparison_policy'])
            return ValidationLayerResult(ValidationLevel.L2, ValidationStatus.INCONCLUSIVE,
                detail=json.dumps(provider_precondition_detail('fixture-no-execution')))
        return run
    return {'automatic-l2-operand-differential': factory,
            'automatic-l2-effect-differential': factory}


def test_real_generated_request_keeps_process_policy_and_dispatches_original_l2_policy(generated):
    _, request, config, _ = generated
    assert request.comparison_policy == comparisons.PROCESS_POLICY
    assert request.comparison_policy != ARCHITECTURAL_COMPARISON_POLICY
    assert config['comparisonContract']['incomingPolicy'] == request.comparison_policy
    assert comparisons.validate(config)['providerPolicy'] == ARCHITECTURAL_COMPARISON_POLICY
    calls = []
    registry = validation_runtime_registry_from_dict({
        'schemaVersion': VALIDATION_RUNTIME_REGISTRY_SCHEMA, 'version': 'test-original-project',
        'validators': {'L2': {'type': 'requirement-driven', 'config': config}}},
        validator_factories=runners(calls))
    result = registry.validator_for(ValidationLevel.L2)(
        level=ValidationLevel.L2, translation_artifact=_artifact(),
        comparison_policy=request.comparison_policy)
    assert result.status is ValidationStatus.INCONCLUSIVE
    assert calls == [ARCHITECTURAL_COMPARISON_POLICY, ARCHITECTURAL_COMPARISON_POLICY]
    assert request.comparison_policy == comparisons.PROCESS_POLICY


def test_same_generated_request_reaches_scoped_original_aggregator(generated, monkeypatch):
    root, request, config, programs = generated
    attempt = blocked()
    result = {'evaluationIdentity': 'fixture-original-evaluation', 'requestIdentity': 'fixture-request',
        'attempts': [attempt], **{side + 'ProgramArtifact': asdict(programs[side]) for side in programs}}
    calls = []
    def registry(payload):
        return validation_runtime_registry_from_dict(payload, validator_factories=runners(calls))
    monkeypatch.setattr(scoped, 'validation_runtime_registry_from_dict', registry)
    # Original provider execution/readback are covered by the Phase212/213
    # retained-execution tests. This fixture isolates actual request dispatch.
    monkeypatch.setattr(bridge, 'typed_l2_context', lambda *a: (_artifact(), config))
    monkeypatch.setattr(bridge, 'check_typed_l2_layer', lambda *a: None)
    assert scoped.disposition(attempt, request) == 'acquire-under-original-provider-preconditions'
    before = deepcopy(result)
    value = scoped.acquire(result, request, root, root / 'acquisition.json')
    assert calls == [ARCHITECTURAL_COMPARISON_POLICY, ARCHITECTURAL_COMPARISON_POLICY]
    assert result == before and not value['formalLayerStatusChanged']
    assert value['attempts'][0]['result']['status'] == 'inconclusive'
    assert not value['semanticApproval']
    assert scoped.check(root / 'acquisition.json', result, request, root) == value
    assert len(calls) == 2  # independent checking executes no provider
    from dataclasses import replace
    wrong = replace(request, comparison_policy='unknown-policy')
    assert scoped.disposition(attempt, wrong) == 'comparison-policy-mismatch'


@pytest.mark.parametrize('change', ['policy', 'level', 'owner', 'project', 'report', 'provider'])
def test_resealed_contract_cannot_grant_foreign_policy_or_provider(generated, change):
    _, _, cfg, _ = generated
    cfg = deepcopy(cfg); value = cfg['comparisonContract']
    if change == 'policy': value['providerPolicy'] = comparisons.PROCESS_POLICY
    elif change == 'level': value['level'] = 'L1'
    elif change == 'owner': value['owner'] = 'caller-assertion'
    elif change == 'project': value['projectEvaluationIdentity'] = 'foreign'
    elif change == 'report': value['semanticProfilePath'] = '/foreign/report.json'
    else: cfg['providers'][0]['validatorType'] = 'command'
    value['contractIdentity'] = d.identity({k: v for k, v in value.items() if k != 'contractIdentity'})
    with pytest.raises(ValueError):
        comparisons.validate(cfg)


def test_contract_without_catalogue_and_legacy_policy_are_separate_dispositions(generated):
    _, request, config, _ = generated
    assert scoped.typed_catalogue(request)
    raw = deepcopy(config); del raw['comparisonContract']
    from dataclasses import replace
    request = replace(request, runtime_registry_template={**request.runtime_registry_template,
        'validators': {'L2': {'type': 'requirement-driven', 'config': raw}}})
    assert scoped.typed_catalogue(request)
    assert scoped.disposition(blocked(), request) == 'comparison-contract-required'
    request = replace(request, comparison_policy=ARCHITECTURAL_COMPARISON_POLICY)
    assert scoped.disposition(blocked(), request) == 'acquire-under-original-provider-preconditions'
    raw['providers'] = []
    request = replace(request, runtime_registry_template={**request.runtime_registry_template,
        'validators': {'L2': {'type': 'requirement-driven', 'config': raw}}})
    assert scoped.disposition(blocked(), request) == 'no-typed-original-catalogue'


def test_live_contract_dependencies_are_rechecked(generated):
    _, _, config, _ = generated
    comparisons.validate(config)
    path = Path(config['semanticProfilePath']); old = path.read_bytes()
    path.write_bytes(old + b' ')
    with pytest.raises(ValueError): comparisons.validate(config)


def test_legacy_context_has_no_native_requirement_exemption():
    from types import SimpleNamespace
    assert evaluation._native_l2_requirements(SimpleNamespace(), Path('/unused-report')) is None
    with pytest.raises(ValueError, match='REGISTRY_INVALID'):
        evaluation._native_l2_requirements(
            SimpleNamespace(runtime_registry_template=True), Path('/unused-report'))


def test_inner_original_resolver_does_not_silently_accept_policy_extensions(generated):
    _, _, config, _ = generated
    from riscv2x86_py.validation_runtime_registry import _requirement_driven_l2_validator
    with pytest.raises(ValueError, match='registry config is malformed'):
        _requirement_driven_l2_validator(config, runners([]))
