"""No layer bypass: original aggregator acquisition and live entry checking."""
from copy import deepcopy
from dataclasses import asdict, replace
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from riscv2x86_py import native_scoped_l2 as scoped
from riscv2x86_py import native_project_l2 as l2
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import automatic_l2_operand as operand
from riscv2x86_py import native_project_shell as shell
from riscv2x86_py import native_original_evaluation as bridge
from riscv2x86_py.l2_provider_artifacts import context_payload
from riscv2x86_py.l2_eligibility import classify_l2_requirements
from riscv2x86_py.translation_validation import ProgramArtifact
from .test_phase212_typed_shell import observed
from .test_project_obligation_assessment import sample
from .l2_profile_fixtures import profile_dict
from .test_evaluation_runner import _setup


def blocked():
    from riscv2x86_py.program_validation_obligations import project_assessment
    spec, observation = sample()
    assessment = project_assessment(spec, observation)
    observation['cases'] = [{'mismatches': []}]
    return {'attemptArtifactId': 'attempt', 'status': 'inconclusive',
        'effectiveValidationProfile': 'architectural', 'validation': {'layers': [
        {'level': 'L0', 'status': 'verified'},
        {'level': 'L1', 'status': 'inconclusive',
         'detail': json.dumps({'obligationAssessment': assessment, 'observations': observation})}]}}


def catalogue():
    from riscv2x86_py.l1_differential import ARCHITECTURAL_COMPARISON_POLICY
    return SimpleNamespace(comparison_policy=ARCHITECTURAL_COMPARISON_POLICY,
        runtime_registry_template={'validators': {'L2': {
        'type': 'requirement-driven', 'config': {'providers': [
            {'validatorType': 'automatic-l2-operand-differential',
             'config': {'typedProjectEntry': {'entry': 'fixture-owned'}}}]}}}})


def test_counterexample_is_failed_even_while_full_program_proofs_are_missing():
    from riscv2x86_py.program_validation_obligations import project_assessment
    spec, observation = sample(); observation['mismatches'] = ['stdout']
    value = project_assessment(spec, observation)
    assert value['l1Status'] == 'failed' and value['l1ReasonCodes']
    assert not value['programRequirementsComplete'] and not value['semanticApproval']


@pytest.mark.parametrize('mutation', ['missing-L0', 'bad-L0', 'failed-L1', 'unavailable',
                                     'mismatch', 'no-typed-entry', 'command', 'formal-L2',
                                     'functional-profile', 'empty-cases', 'wrong-policy'])
def test_acquisition_is_not_an_unconditional_later_layer_run(mutation):
    attempt, request = blocked(), catalogue()
    assert scoped.disposition(attempt, request) == 'acquire-under-original-provider-preconditions'
    layers = attempt['validation']['layers']
    if mutation == 'missing-L0': del layers[0]
    elif mutation == 'bad-L0': layers[0]['status'] = 'inconclusive'
    elif mutation == 'failed-L1': layers[1]['status'] = 'failed'
    elif mutation in ('unavailable', 'mismatch'):
        detail = json.loads(layers[1]['detail'])
        detail['obligationAssessment']['boundedProcessObservableStatus'] = mutation
        layers[1]['detail'] = json.dumps(detail)
    elif mutation == 'formal-L2': layers.append({'level': 'L2', 'status': 'inconclusive'})
    elif mutation == 'functional-profile': attempt['effectiveValidationProfile'] = 'functional'
    elif mutation == 'wrong-policy': request.comparison_policy = 'other'
    elif mutation == 'empty-cases':
        detail = json.loads(layers[1]['detail']); detail['observations']['cases'] = []
        layers[1]['detail'] = json.dumps(detail)
    elif mutation == 'no-typed-entry': request.runtime_registry_template['validators']['L2']['config']['providers'][0]['config'] = {}
    else: request.runtime_registry_template['validators']['L2']['config']['providers'][0]['validatorType'] = 'command'
    assert scoped.disposition(attempt, request) != 'acquire-under-original-provider-preconditions'


def test_sibling_entry_check_groups_live_work_but_never_reuses_validity(tmp_path, monkeypatch):
    paths = []
    for name in ('spec', 'request', 'app'):
        path = tmp_path / name; path.write_text('{}'); paths.append(str(path))
    cfg = {'schemaVersion': operand.AUTO_L2_OPERAND_SCHEMA,
        'typedProjectEntry': dict(zip(('specPath', 'requestPath', 'applicabilityPath'), paths))}
    expected = l2.registry_descriptor(cfg, ['fragment'], 'requirements', 'report', 'resolved')
    calls = []
    def derive(*args): calls.append(args); return deepcopy(expected)
    monkeypatch.setattr(l2, 'entry_descriptor', derive)
    providers = expected['config']['providers']
    assert len(l2.check_entry_templates(providers, expected['config'])) == 2
    assert len(calls) == 1
    l2.check_entry_templates(providers, expected['config']); assert len(calls) == 2
    bad = deepcopy(providers); bad[1]['config']['typedProjectEntry']['sourceBuild'] = 'unbound'
    with pytest.raises(ValueError, match='TEMPLATE_MISMATCH'):
        l2.check_entry_templates(bad, expected['config'])
    def mutate(*args):
        Path(paths[0]).write_text('changed during derivation'); return deepcopy(expected)
    monkeypatch.setattr(l2, 'entry_descriptor', mutate)
    with pytest.raises(ValueError): l2.check_entry_templates(providers, expected['config'])


def test_original_aggregator_acquires_both_dimensions_without_changing_formal_layers(observed, tmp_path, monkeypatch):
    cfg, args, _, _, _, finding = observed
    # Upstream typed ingress is fixture-owned. Observations, shell proof,
    # original aggregator and readback are real host-compiler fixture results.
    report = d.read(cfg['translatedReport'])
    profile = profile_dict('fragment')
    report['findings'][0]['l2SemanticProfile'] = profile
    report['findings'][0]['translationOutcome'] = 'emitted'
    project.write(Path(cfg['translatedReport']), report)
    artifact = replace(args['translation_artifact'], l2_semantic_profile_identity=profile['profileIdentity'],
                       l2_pattern_kind='scalar')
    # Fresh original executions for the actual profile and distinct provider
    # identities; an old result cannot be relabelled as another provider.
    retained = {}
    for provider_id in (l2.PROVIDER, shell.PROVIDER):
        run_config = deepcopy(cfg)
        if provider_id == shell.PROVIDER:
            for key in ('workDirectory', 'replayDirectory'): run_config[key] += '-shell'
        retained[provider_id] = operand.build_auto_l2_operand_validator(run_config)(
            **{**args, 'translation_artifact': artifact, 'l2_provider_id': provider_id})
        assert retained[provider_id].status.value == 'verified'
    manifest = tmp_path / 'requirements.json'
    project.write(manifest, classify_l2_requirements(report))
    descriptor = l2.registry_descriptor({**cfg, 'typedProjectEntry': {'fixture': 'owned'}}, ['fragment'],
                                        manifest, cfg['translatedReport'], tmp_path / 'resolved.json')
    descriptor['config']['fragmentId'] = 'fragment'
    original_request, _, _ = _setup(tmp_path / 'template')
    from riscv2x86_py.l1_differential import ARCHITECTURAL_COMPARISON_POLICY
    request = replace(original_request, comparison_policy=ARCHITECTURAL_COMPARISON_POLICY, runtime_registry_template={
        **original_request.runtime_registry_template, 'validators': {'L2': descriptor}})
    attempt = blocked(); attempt['translationArtifact'] = context_payload(artifact)
    source = ProgramArtifact('source', str(tmp_path / 'source'), 'executable', 'sha256:' + '1' * 64)
    target = replace(source, artifact_id='target', artifact_path=str(tmp_path / 'target'))
    result = {'evaluationIdentity': 'original-evaluation', 'requestIdentity': 'original-request',
        'attempts': [attempt], 'sourceProgramArtifact': asdict(source), 'targetProgramArtifact': asdict(target)}
    # Preserve the actual retained original run. Only typed ingress and program
    # paths are fixture-owned here; neither can grant provider evidence closure.
    monkeypatch.setattr(bridge, 'typed_l2_context', lambda *a: (artifact, descriptor['config']))
    monkeypatch.setattr(operand, 'build_auto_l2_operand_validator', lambda *a, **k: lambda **kw: retained[kw['l2_provider_id']])
    monkeypatch.setattr(shell, 'build_auto_l2_operand_validator', lambda *a, **k: lambda **kw: retained[kw['l2_provider_id']])
    work = Path(cfg['workDirectory']).parent
    path = tmp_path / 'acquisition.json'; before = deepcopy(result)
    value = scoped.acquire(result, request, work, path)
    assert result == before
    assert [x['level'] for x in attempt['validation']['layers']] == ['L0', 'L1']
    summary = scoped.summary(value)
    assert summary['attempts'][0]['status'] == 'verified'
    assert [x['dimension'] for x in summary['attempts'][0]['dimensions']] == ['logical_operands', 'shell_semantics']
    assert not value['formalLayerStatusChanged'] and not value['semanticApproval']
    from riscv2x86_py.l2_results import L2FragmentResult
    from riscv2x86_py.l2_provider_artifacts import read_provider_evidence
    fragment = L2FragmentResult.from_dict(json.loads(value['attempts'][0]['result']['detail']))
    assert len(read_provider_evidence(fragment, case_root=tmp_path)) == 2
    # A resealed plan cannot remove a required dimension. Checking must derive
    # the original resolver plan from the live request, not trust the index.
    plan_path = tmp_path / 'resolved.json'; original_plan = plan_path.read_bytes()
    plan = d.read(plan_path); plan['bindings'] = plan['bindings'][:1]
    from riscv2x86_py.l2_validator_resolution import _identity
    plan['planIdentity'] = _identity({k: v for k, v in plan.items() if k != 'planIdentity'})
    project.write(plan_path, plan)
    with pytest.raises(ValueError, match='PLAN_REDERIVATION'):
        scoped.check(path, result, request, work)
    plan_path.write_bytes(original_plan)
    narrower = L2FragmentResult.close(fragment_id=artifact.fragment_id,
        requirement_identity=fragment.requirement_identity,
        required_dimensions=fragment.required_dimensions[:1], dimension_results=fragment.dimension_results[:1])
    with pytest.raises(ValueError, match='REQUIREMENT_BINDING'):
        bridge.check_typed_l2_plan(narrower, artifact, descriptor['config'])
    false_refusal = L2FragmentResult.reject_precondition(fragment_id=artifact.fragment_id,
        requirement_identity=fragment.requirement_identity, required_dimensions=fragment.required_dimensions,
        reason_codes=['l2.requirement.not-eligible'], failure_stage='requirement_classification', eligibility_status='eligible')
    with pytest.raises(ValueError, match='INVOCATIONS_REQUIRED'):
        bridge.check_typed_l2_plan(false_refusal, artifact, descriptor['config'])
    files = {str(p): (p.read_bytes(), p.stat().st_mtime_ns) for p in work.rglob('*') if p.is_file()}
    assert scoped.check(path, result, request, work) == value
    assert files == {str(p): (p.read_bytes(), p.stat().st_mtime_ns) for p in work.rglob('*') if p.is_file()}
    wrong = deepcopy(value); wrong['attempts'].clear(); project.write(path, wrong)
    with pytest.raises(ValueError, match='ACCOUNTING'): scoped.check(path, result, request, work)
    project.write(path, value)
    wrong = deepcopy(result); wrong['evaluationIdentity'] = 'other'
    with pytest.raises(ValueError, match='EVALUATION_MISMATCH'): scoped.check(path, wrong, request, work)


def test_noneligible_acquisition_never_constructs_a_provider(tmp_path, monkeypatch):
    result = {'evaluationIdentity': 'original', 'requestIdentity': 'request', 'attempts': [blocked()]}
    request = catalogue(); result['attempts'][0]['validation']['layers'][0]['status'] = 'failed'
    monkeypatch.setattr(scoped, 'validation_runtime_registry_from_dict', lambda *a, **k: pytest.fail('invoked provider'))
    path = tmp_path / 'record.json'
    value = scoped.acquire(result, request, tmp_path, path)
    assert value['attempts'][0]['result'] is None
    assert scoped.check(path, result, request, tmp_path) == value
    value['attempts'][0]['result'] = {'status': 'verified'}; project.write(path, value)
    with pytest.raises(ValueError, match='UNAUTHORIZED'): scoped.check(path, result, request, tmp_path)
