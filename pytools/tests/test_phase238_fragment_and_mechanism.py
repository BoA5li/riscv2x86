"""Mechanism dispatch and paired statement evidence without corpus-specific paths."""
import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from riscv2x86_py import project_l1_fragments as l1
from riscv2x86_py.l3_fence_route import mechanism_comparison
from riscv2x86_py.l3_intent_requirements import classify_l3_requirements
from riscv2x86_py.l3_mechanism_contract import FENCE, SCHEMA, derive
from riscv2x86_py.l3_provider_resolution import provider_from_dict, resolve_l3_execution_plan
from riscv2x86_py.l3_scoped_policy import select
from riscv2x86_py.l3_trace_support import digest, identity
from .test_l3_fence_trace import fixture, reports
from .test_l3_provider_resolution import _provider


def test_real_compiler_records_each_dynamic_statement(tmp_path):
    compiler = shutil.which('gcc')
    if not compiler:
        pytest.skip('native GNU C compiler unavailable')
    token = 'd' * 24
    variants = {
        'source': (b'int main(int n, char **v) { int x=4; if(n>1) '
                   b'__asm__ volatile("incl %0" : "+r"(x)); return x; }',
                   b'__asm__ volatile("incl %0" : "+r"(x));'),
        'target': (b'int main(int n, char **v) { int x=4; if(n>1) x += 1; return x; }',
                   b'x += 1;'),
    }
    for side, (raw, statement) in variants.items():
        begin = raw.index(statement)
        selected = [{'ranges': {side: [begin, begin + len(statement)]}}]
        file = tmp_path / (side + '.i')
        file.write_bytes(l1.instrument(raw, selected, side, token))
        output = tmp_path / side
        subprocess.run([compiler, '-O2', str(file), '-o', str(output)], check=True,
                       capture_output=True)
        for args, code, seen in (([], 4, False), (['go'], 5, True)):
            run = subprocess.run([str(output), *args], capture_output=True)
            assert run.returncode == code
            clean, records = l1.decode(run.stderr, token, 1)
            assert clean == b'' and records == {0: [seen, seen]}


@pytest.mark.parametrize('mutation', ['missing', 'duplicate', 'bad-state'])
def test_missing_or_invalid_markers_cannot_supply_coverage(mutation):
    token = 'a' * 24
    prefix = f'RV2X86-L1:{token}:0:'.encode()
    good = prefix + b'11\n'
    streams = {'missing': b'', 'duplicate': good * 2, 'bad-state': prefix + b'01\n'}
    with pytest.raises(ValueError, match='FRAGMENT_L1_PROBE_RECORD'):
        l1.decode(streams[mutation], token, 1)


def test_baseline_and_instrumented_outputs_are_compared_separately():
    valid = {'exit': 0, 'failure': None, 'stdout': b'1', 'stderr': b''}
    corrected = dict(valid, stdout=b'2')
    pair = {'source': valid, 'target': valid}
    changed = {'source': valid, 'target': corrected}
    assert l1.compare_case(pair, pair, [0]) == 'verified'
    assert l1.compare_case(pair, changed, [0]) == 'inconclusive'
    assert l1.compare_case(changed, changed, [0]) == 'failed'


def _mechanism_profile(tmp_path):
    from riscv2x86_py.l3_fence_intent import produce
    from riscv2x86_py.l3_intent_requirements import _hash

    finding, functions = fixture(tmp_path)
    from .test_l3_scalar_trace import request as make_request
    request = make_request(finding)
    request['candidates'][0]['compilerFunctions'] = functions
    del request['requestIdentity']
    request['requestIdentity'] = _hash(request)
    profile, = produce(request, scoped=True)['profiles']
    assert profile['complete'], profile
    finding['l3IntentProfile'] = profile
    req, = classify_l3_requirements({'findings': [finding]}).requirements
    return profile, req


def test_declared_mechanism_routes_only_to_explicit_bound_provider(tmp_path):
    profile, req = _mechanism_profile(tmp_path)
    assert select(req)['requiredProperties'] == [FENCE]
    contract = derive(req, SimpleNamespace(translation_plan_id='plan:0'))
    path = tmp_path / 'contract.json'
    path.write_text(json.dumps(contract.payload))
    raw = _provider(path, digest(path), validator='l3-executed-mechanism', kind='explicit',
                    fragments=[req['fragmentId']])
    raw.update(experimentClasses=['execution_mechanism'], propertyDimensions=['execution_mechanism'],
               contractSchemas=[SCHEMA], sourceCapabilities=profile['sourceCapabilities'],
               targetCapabilities=profile['targetCapabilities'])
    args = dict(execution_profile='rv64-to-x86',
                source_capabilities=tuple(profile['sourceCapabilities']),
                target_capabilities=tuple(profile['targetCapabilities']),
                environment_identity=identity('env'), source_artifact_digest=identity('source'),
                target_artifact_digest=identity('target'), validator_types={'l3-executed-mechanism'},
                translation_plan_id='plan:0', scoped=True)
    assert resolve_l3_execution_plan(req, profile, (provider_from_dict(raw),), **args)['bindingStatus'] == 'resolved'
    assert resolve_l3_execution_plan(req, profile, (), **args)['bindingStatus'] == 'inconclusive'
    path.write_text(json.dumps(dict(contract.payload, fragmentId='unrelated')))
    raw['config']['contractDigest'] = digest(path)
    invalid = resolve_l3_execution_plan(req, profile, (provider_from_dict(raw),), **args)
    assert invalid['bindingStatus'] == 'inconclusive'


@pytest.mark.parametrize('kind,want', [('full', 'verified'), ('partial', 'failed'), ('missing-events', 'inconclusive')])
def test_mechanism_distinguishes_counterexample_from_unobserved(tmp_path, kind, want):
    observed, spec, _, _ = reports(tmp_path)
    if kind == 'partial':
        observed['target']['mechanism']['orderedPairs'] = []
    if kind == 'missing-events':
        observed['target']['fenceEvents'] = []
    assert mechanism_comparison(observed, spec)['status'] == want


from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured


def test_natural_path_uses_real_relinked_libraries_and_retained_logs(toy_project, monkeypatch):
    from riscv2x86_py import native_experiment_driver as driver
    from riscv2x86_py import native_project_evaluation as project
    root, _, spec, programs = toy_project
    run = driver.command

    def native_both(argv, *args):
        return run(argv[3:] if argv[:2] == ['/usr/bin/env', '-L'] else argv, *args)

    monkeypatch.setattr(driver, 'command', native_both)
    baseline = root / 'baseline-run'
    project.observe(spec, programs['source'], programs['target'], baseline)
    raw = {
        'source': b'int value(void){int t=0; __asm__ volatile("" : "+r"(t)); return t;}',
        'target': b'int value(void){int t=0; t+=0; return t;}',
    }
    statements = {'source': b'__asm__ volatile("" : "+r"(t));', 'target': b't+=0;'}
    ranges = {side: [raw[side].index(statement), raw[side].index(statement)+len(statement)]
              for side, statement in statements.items()}
    selected = [{'instanceBindingIdentity': 'arbitrary', 'ranges': ranges}]
    bindings = [{'instanceBindingIdentity': 'arbitrary', 'disposition': 'selected'}]
    output = root / 'fragment-run'
    output.mkdir()
    token = 'e' * 24
    spec_path = str(root / 'project.json')
    l1._run_pair(spec_path, spec, output, selected, raw, token)
    rows = l1._facts(spec_path, spec, baseline, output, bindings, selected, raw, token)
    assert rows[0]['status'] == 'verified'
    assert rows[0]['comparedHitCaseIndices'] == [0]
    assert rows[0]['cases'][0]['probeEvents'] == {side: [True, True] for side in l1.SIDES}


def test_labels_only_the_requested_function(tmp_path):
    from riscv2x86_py.l3_fence_deployment import label_function
    assembly = """
first:
#APP
nop
#NO_APP
.size first, .-first
other:
#APP
mfence
#NO_APP
.size other, .-other
"""
    labeled = label_function(assembly, 'other')
    assert '__rv2x86' not in labeled.split('other:')[0]
    assert '__rv2x86_control_begin:\nmfence' in labeled


@pytest.mark.parametrize('expected', ['verified', 'failed'])
def test_scoped_production_audit_rederives_mechanism_and_interface(tmp_path, monkeypatch, expected):
    from dataclasses import asdict, replace
    from riscv2x86_py import l3_fence_route as route
    from riscv2x86_py.l2_compiler_interface import RESULT, identity as interface_digest
    from riscv2x86_py.l3_execution_context import L3ExecutionContext
    from riscv2x86_py.l3_production_acceptance import audit_evaluation
    from riscv2x86_py.l3_scoped_policy import INTERFACE_SCOPE
    from .test_l3_production_ingress import program
    from .test_translation_validation import _translation

    profile, req = _mechanism_profile(tmp_path)
    source, target = program(tmp_path, 'source'), program(tmp_path, 'target')
    artifact = replace(_translation(), fragment_id=req['fragmentId'], proof_identity=req['proofIdentity'],
                       effect_relation_set_identity=req['approvedTargetRelationIdentity'])
    observed, spec_data, deployment, _ = reports(tmp_path)
    if expected == 'failed':
        from riscv2x86_py.l3_fence_machine import mechanism
        actual = mechanism(bytes.fromhex('0faee8'), 62)
        observed['target']['mechanism'] = actual
        for event in observed['target']['fenceEvents']:
            event.update(kind=actual['kind'], mechanismIdentity=actual['mechanismIdentity'])
    app = {'requirement': req, 'deployment': deployment}
    dispatch = derive(req, artifact)
    context = L3ExecutionContext.create(source, target)
    bindings = {side: context.request_binding(side) for side in ('source', 'target')}
    attempt_id, manifest_id = identity('attempt'), identity('candidate')
    interface = {'schemaVersion': RESULT, 'scope': INTERFACE_SCOPE, 'status': 'verified',
                 'fragmentId': artifact.fragment_id, 'findingId': req['findingId'],
                 'attemptId': attempt_id, 'candidateManifestId': manifest_id, 'reasonCodes': [],
                 'requirementIdentity': identity('l2-req'), 'shellRelationIdentity': identity('shell'),
                 'checks': [{'property': 'compiler_visibility', 'status': 'verified'}]}
    evidence = [identity(0), identity(1), interface_digest(interface)]
    prior = [SimpleNamespace(evidence_identity=item) for item in evidence]
    fragment, comparison = route.dimensions(app, observed, bindings, artifact, source, target,
                                             prior, INTERFACE_SCOPE, dispatch)
    detail = {'platformReports': observed, 'executionBindings': bindings, 'fragmentResult': fragment,
              'comparison': comparison, 'propertyObligations': spec_data['obligations'],
              'fenceDeployment': deployment, 'physicalMicroarchitectureClaimed': False,
              'reasonCodes': comparison['executionMechanism']['reasonCodes'],
              'providerContractIdentity': dispatch.identity}
    layers = [{'level': kind, 'status': 'verified', 'evidenceIdentity': value,
               'detail': json.dumps(interface) if kind == 'L2' else '{}'}
              for kind, value in zip(('L0', 'L1', 'L2'), evidence)]
    layers.append({'level': 'L3', 'status': expected, 'evidenceIdentity': identity(detail),
                   'detail': json.dumps(detail)})
    report = {'findings': [{'fragment': {'id': artifact.fragment_id}, 'translationOutcome': 'emitted',
                            'l3IntentProfile': profile}]}
    raw = dict(asdict(artifact), preservation_mode=artifact.preservation_mode.value,
               ignored_source_state=list(artifact.ignored_source_state))
    evaluation = {'status': expected, 'sourceProgramArtifact': asdict(source),
                  'targetProgramArtifact': asdict(target), 'candidateManifestId': manifest_id,
                  'translationEvaluationLink': {'l3Requirements': classify_l3_requirements(report).to_dict()},
                  'attempts': [{'fragmentId': artifact.fragment_id, 'attemptArtifactId': attempt_id,
                                'translationArtifact': raw, 'status': expected,
                                'validation': {'status': expected, 'layers': layers}}]}
    monkeypatch.setattr(route, 'replay', lambda *_args, **_kwargs: app)
    audited = audit_evaluation(evaluation, scoped_fences=True)
    assert audited['status'] == audited['fragments'][0]['status'] == expected
    assert audited['fragments'][0]['independentResultAuditComplete']
    assert audited['fragments'][0]['productionAcceptanceComplete'] == (expected == 'verified')
    if expected == 'failed':
        with pytest.raises(ValueError, match='evaluation-not-verified'):
            audit_evaluation(evaluation)
    layers[2]['evidenceIdentity'] = identity('unrelated L2 result')
    with pytest.raises(ValueError, match='invalid-compiler-interface-evidence'):
        audit_evaluation(evaluation, scoped_fences=True)


from .test_native_original_api import native_pair


def test_api_variant_reuses_typed_driver_and_link_attribution(native_pair):
    from riscv2x86_py import native_original_api as api
    spec_path, request_path, paths, root, spec = native_pair
    baseline = root / 'checked-api'
    value = api.acquire(spec_path, request_path, baseline, builds=paths)
    assert value['linkAttributedObservationStatus'] == 'observed-agreement'
    builds = {side: l1.d.read(path) for side, path in paths.items()}
    variant = root / 'api-relinked'
    l1._api_runs(spec_path, spec, builds, baseline, variant, readback=False)
    _, request, binding = l1._api_runs(spec_path, spec, builds, baseline, variant, readback=True)
    assert api.compare_runs({name: l1.d.read(variant / name / 'execution.json')
                             for name in ('run-source', 'run-target')},
                            variant, binding, request['domain'])['processObservationStatus'] == 'observed-agreement'


@pytest.mark.parametrize('outcome,exit_code', [('verified', 0), ('failed', 1), ('inconclusive', 2)])
def test_scoped_fence_runner_audits_once_and_keeps_verdict(tmp_path, monkeypatch, outcome, exit_code):
    import importlib.util
    from pathlib import Path
    import sys
    from riscv2x86_py import l3_fence_backend, l3_production_acceptance

    experiments = Path(__file__).resolve().parents[2] / 'experiment'
    monkeypatch.syspath_prepend(str(experiments))
    spec = importlib.util.spec_from_file_location('phase239_runner', experiments / 'run_l3_fence_trace.py')
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    source, frontend, backend = (tmp_path / name for name in ('fence.c', 'frontend', 'backend.json'))
    for path in (source, frontend, backend):
        path.write_text('{}')
    output = tmp_path / 'result'
    monkeypatch.setattr(l3_fence_backend, 'validate', lambda path: None)
    calls = []

    def evaluate(command, **_):
        assert '--l3-scoped-fence' in command and '--require-l3' not in command
        directory = output / 'batch'
        directory.mkdir()
        (directory / 'case.json').write_text(json.dumps({'status': outcome}))
        (directory / 'batch-evaluation.json').write_text(json.dumps({
            'cases': [{'caseId': 'fence', 'resultPath': 'case.json'}]}))
        return SimpleNamespace(returncode=0 if outcome == 'verified' else 1)

    def audit(report, *, scoped_fences):
        calls.append((report['status'], scoped_fences))
        if outcome == 'inconclusive':
            raise ValueError('no trace')
        return {'fragments': [{'status': outcome, 'independentResultAuditComplete': True}]}

    monkeypatch.setattr(runner.subprocess, 'run', evaluate)
    monkeypatch.setattr(l3_production_acceptance, 'audit_evaluation', audit)
    monkeypatch.setattr(sys, 'argv', ['run_l3_fence_trace', '--scoped', '--input', str(source),
                                    '--frontend', str(frontend), '--backend', str(backend),
                                    '--output', str(output)])
    assert runner.main() == exit_code
    assert calls == [(outcome, True)]
    result = json.loads((output / 'run-status.json').read_text())
    assert result['productionAcceptanceComplete'] == (outcome == 'verified')
    assert result['independentResultAuditComplete'] == (outcome != 'inconclusive')
    assert bool(result.get('auditGaps')) == (outcome == 'inconclusive')
