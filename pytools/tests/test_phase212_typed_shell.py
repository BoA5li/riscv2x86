"""Bounded shell execution with explicit fixture-owned compiler ingress.

Host tests exercise original observer generation/compilers/parsers/evidence;
they do not claim RISC-V, full ABI, callee legality or program approval.
"""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import shutil

import pytest

from riscv2x86_py import native_project_shell as shell
from riscv2x86_py import native_project_l2 as l2
from riscv2x86_py import automatic_l2_operand as operand
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import program_checked_evidence as evidence
from riscv2x86_py.l2_evidence_closure import validated_provider_evidence
from riscv2x86_py.translation_validation import ValidationLevel
from riscv2x86_py.l1_differential import ARCHITECTURAL_COMPARISON_POLICY
from .test_phase211_checked_program_evidence import receipt_pair, inventory_receipt
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured
from .test_l2_local_observation import setup, H
from .test_native_project_l2_entry import backend
from .test_native_original_api import native_pair


@pytest.fixture
def observed(tmp_path, monkeypatch):
    if not shutil.which('gcc'): pytest.skip('host GCC required')
    from riscv2x86_py.automatic_l2_authority import _scalar_authority
    from riscv2x86_py.l2_fragment_execution import ProgramExecutionAuthority
    from .test_automatic_l2_operand import _artifact
    f, fn, _, source, target, _, graph = setup(tmp_path)
    fn.update(returnType='unsigned long', parameterTypes=['unsigned long'])
    fn['l2OperandBoundary'].update(complete=True, fragmentCandidates=[{}], declarationReferenceCounts={})
    a = f['approvalArtifact']
    a['l2ProgramExecutionAuthority'] = ProgramExecutionAuthority('program', 'function', ('fragment',),
        graph.graph_identity, 'shared_independent', True).to_dict()
    from riscv2x86_py.l2_fragment_execution import identity
    shell_identity = identity({'schemaVersion': 'riscv2x86.shell-relation-binding.v1',
        'fragmentId': 'fragment', 'proofIdentity': a['proofIdentity'],
        'shellRelation': a['l2EffectProofFacts']['shellRelation']})
    sidecar = _scalar_authority(f, [fn], shell_identity)
    a['l2AuthoritySidecar'] = sidecar.to_dict()
    a['l2OperandObservationAuthority'] = sidecar.operand_observation_authority.to_dict()
    artifact = replace(_artifact(), shell_facts_identity=sidecar.shell_fact_identity,
        proof_identity=a['proofIdentity'], l2_authority_identity=sidecar.authority_identity,
        effect_relation_set_identity=sidecar.effect_relation_set_identity, l2_authority_complete=True)
    report = tmp_path / 'report.json'; project.write(report, {'findings': [f], 'functions': [fn]})
    cfg = {'schemaVersion': operand.AUTO_L2_OPERAND_SCHEMA,
        'sourcePath': str(source), 'targetPath': str(target),
        'sourceDigest': fn['sourceDigest'], 'targetDigest': fn['sourceDigest'],
        'translatedReport': str(report), 'functions': [fn], 'workDirectory': str(tmp_path / 'work'),
        'replayDirectory': str(tmp_path / 'replay'), 'timeoutSeconds': 10, 'seed': 1, 'qemuBinary': '/usr/bin/env'}
    real_run = operand._run
    def host_run(argv, cwd, timeout):
        if argv[0] == 'riscv64-linux-gnu-gcc':
            argv = ['gcc', *(a for a in argv[1:] if not a.startswith(('-march=', '-mabi='))) ]
        return real_run(argv, cwd, timeout)
    monkeypatch.setattr(operand, '_run', host_run)
    args = dict(level=ValidationLevel.L2, comparison_policy=ARCHITECTURAL_COMPARISON_POLICY,
                translation_artifact=artifact, l2_provider_id=shell.PROVIDER)
    result = operand.build_auto_l2_operand_validator(cfg)(**args)
    assert result.status.value == 'verified', result.detail
    authority = d.read(tmp_path / 'replay/operand-authority.json')
    observation = d.read(tmp_path / 'replay/operand-observation.json')
    return cfg, args, result, authority, observation, f


def test_original_host_visits_project_into_distinct_shell_evidence(observed, monkeypatch):
    cfg, args, operand_result, authority, observation, f = observed
    projected = shell._project(authority, observation, f, args['translation_artifact'])
    assert projected['caseCount'] == 8
    assert len(projected['source']['visits']) == 16
    # Only typed ingress is fixture-owned here. The ORIGINAL operand run above
    # produced the execution; the shell projector cannot invoke another path.
    def retained(config, **kwargs):
        return lambda **args: operand_result
    monkeypatch.setattr(shell, 'build_auto_l2_operand_validator', retained)
    effect = shell.effect_config({**cfg, 'typedProjectEntry': {'fixture': 'ingress-owned'}})
    run = shell.build_validator(effect)
    result = run(**args)
    assert result.status.value == 'verified', result.detail
    closure, reasons = validated_provider_evidence(json.loads(result.detail), args['translation_artifact'],
        dimension='shell_semantics', provider_id=shell.PROVIDER)
    assert closure is not None and not reasons
    assert validated_provider_evidence(json.loads(result.detail), args['translation_artifact'],
        dimension='logical_operands', provider_id=shell.PROVIDER)[0] is None
    path = Path(cfg['replayDirectory']) / 'shell-observation.json'
    before = path.read_bytes(), path.stat().st_mtime_ns
    assert shell.build_validator(effect, readback=True)(**args) == result
    assert before == (path.read_bytes(), path.stat().st_mtime_ns)
    path.write_bytes(path.read_bytes() + b' ')
    assert shell.build_validator(effect, readback=True)(**args).status.value == 'inconclusive'


@pytest.mark.parametrize('mutation', ['zero', 'case', 'order', 'target-order', 'proof', 'shell', 'plan'])
def test_operand_agreement_does_not_replace_shell_proof_or_instance_visits(observed, mutation):
    _, args, _, authority, observation, finding = observed
    authority, observation, finding = deepcopy(authority), deepcopy(observation), deepcopy(finding)
    if mutation == 'zero': observation['sourceTracePayload']['visits'] = []
    elif mutation == 'case': observation['entryCaseCount'] = 9
    elif mutation == 'order': observation['sourceTracePayload']['visits'][0][1] = 3
    elif mutation == 'target-order': observation['targetTracePayload']['visits'].reverse()
    elif mutation == 'proof': finding['approvalArtifact']['l2EffectProofFacts']['proofIdentity'] = H(9)
    elif mutation == 'shell': authority['localObservationPlan']['shellCompatibilityDecision']['disposition'] = 'precondition_rejected'
    else: observation['localObservationPlanIdentity'] = H(9)
    with pytest.raises((ValueError, TypeError)):
        shell._project(authority, observation, finding, args['translation_artifact'])


def test_original_provider_refusal_cannot_be_promoted_to_shell_pass(observed, monkeypatch):
    cfg, args, original, *_ = observed
    from riscv2x86_py.validation_status import ValidationStatus
    refused = replace(original, status=ValidationStatus.INCONCLUSIVE)
    monkeypatch.setattr(shell, 'build_auto_l2_operand_validator', lambda *a, **k: lambda **kw: refused)
    assert shell.build_validator(shell.effect_config({**cfg, 'typedProjectEntry': {}}))(**args) == refused


def test_inventory_consumption_uses_one_live_original_dependency_check(inventory_receipt, monkeypatch):
    _, spec, _, _, refs = inventory_receipt
    original = project.check; calls = []
    def checked(path):
        calls.append(str(path)); return original(path)
    monkeypatch.setattr(project, 'check', checked)
    assert evidence.inspect(spec['projectEvaluationIdentity'], refs) == ['recorded-project-builds', 'bounded-machine-inventory']
    assert len(calls) == 1
    bad = deepcopy(refs); bad['builds']['source'] = bad['builds']['target']
    with pytest.raises(ValueError): evidence.inspect(spec['projectEvaluationIdentity'], bad)
    assert len(calls) == 2  # independent call rechecks live inputs, not a cache hit


def test_typed_registry_declares_both_dimensions_with_separate_providers():
    cfg = {'schemaVersion': operand.AUTO_L2_OPERAND_SCHEMA, 'workDirectory': 'work', 'replayDirectory': 'replay'}
    value = l2.registry_descriptor(cfg, ['fragment'], 'requirements', 'report', 'resolved')['config']
    assert value['environmentCapabilities'] == ['logical_operand_observation', 'shell_observation']
    assert [p['supportedDimensions'] for p in value['providers']] == [['logical_operands'], ['shell_semantics']]
    assert value['providers'][1]['config']['workDirectory'] == 'work-shell'
    assert l2.planning_descriptor('r', 's', 't')['config']['providers'] == []


def test_formal_build_template_is_rederived_and_cannot_hide_arbitrary_placeholders(monkeypatch, tmp_path):
    paths = {}
    for name in ('spec', 'request', 'app'):
        path = tmp_path / name; path.write_text('{}'); paths[name] = str(path)
    expected = l2.registry_descriptor({'schemaVersion': operand.AUTO_L2_OPERAND_SCHEMA,
        'typedProjectEntry': {'specPath': paths['spec'], 'requestPath': paths['request'], 'applicabilityPath': paths['app'],
            'sourceBuild': '${SOURCE_ARTIFACT_PATH}.project/result.json',
            'targetBuild': '${TARGET_ARTIFACT_PATH}.project/result.json'}}, ['f'], 'r', 's', 't')
    monkeypatch.setattr(l2, 'entry_descriptor', lambda *a: deepcopy(expected))
    provider = expected['config']['providers'][0]
    assert l2.check_entry_template(provider, expected['config'])['requestPath'] == paths['request']
    bad = deepcopy(provider); bad['config']['typedProjectEntry']['sourceBuild'] = '${WORK_DIR}/foreign.json'
    with pytest.raises(ValueError, match='TEMPLATE_MISMATCH'): l2.check_entry_template(bad, expected['config'])


def test_checked_typed_request_registers_formal_builds_without_api_runtime(backend, monkeypatch):
    cfg, _, _, _, root = backend
    from riscv2x86_py import native_original_applicability as app
    typed = cfg['typedProjectEntry']
    report = d.read(cfg['translatedReport'])
    report['findings'] = [{'fragment': {'id': 'chosen'},
                           'physicalEditBinding': {'instanceBindingIdentity': 'instance-1'}}]
    project.write(cfg['translatedReport'], report)
    apath = root / 'app.json'; project.write(apath, {'project': d.snapshot(typed['specPath'])})
    monkeypatch.setattr(app, 'check', lambda path: d.read(path))
    # Original run/materialization ingress is fixture-owned, like native_pair.
    monkeypatch.setattr(project, 'expected_input_digest', lambda spec, side: cfg[side + 'Digest'])
    descriptor = l2.entry_descriptor(typed['specPath'], typed['requestPath'], apath,
                                     root / 'requirements.json', 'resolved')
    providers = descriptor['config']['providers']
    assert len(providers) == 2
    assert all(p['fragmentIds'] == ['chosen'] for p in providers)
    assert providers[0]['config']['sourcePath'] == '${SOURCE_PATH}'
    assert providers[0]['config']['typedProjectEntry']['sourceBuild'] == '${SOURCE_ARTIFACT_PATH}.project/result.json'
    for provider in providers:
        assert l2.check_entry_template(provider, descriptor['config'])['requestPath'] == typed['requestPath']
    changed = deepcopy(providers[1]); changed['config']['targetDigest'] = H(0)
    with pytest.raises(ValueError, match='TEMPLATE_MISMATCH'):
        l2.check_entry_template(changed, descriptor['config'])
    assert not (root / 'api/result.json').exists()


def test_formal_readback_reexecutes_no_tools_and_rejects_resealed_child_results(observed, monkeypatch):
    from types import SimpleNamespace
    from riscv2x86_py import native_original_evaluation as bridge
    from riscv2x86_py import l2_provider_artifacts as artifacts
    from riscv2x86_py.l2_results import L2FragmentResult
    cfg, args, retained, *_ = observed
    work = Path(cfg['workDirectory']).parent
    provider = {'providerId': shell.PROVIDER, 'validatorType': 'automatic-l2-operand-differential',
                'config': {**cfg, 'typedProjectEntry': {'fixture': 'ingress-owned'}}}
    descriptor = {'type': 'requirement-driven', 'config': {
        'providers': [provider], 'resolvedPlanPath': str(work / 'replay/resolved.json')}}
    request = SimpleNamespace(runtime_registry_template={'validators': {'L2': descriptor}},
        source_root=str(work), source_relative_path='input.i', target_relative_path='input.i',
        translated_report=cfg['translatedReport'], attempt_archive=str(work / 'archive.json'))
    result = {'sourceProgramArtifact': {'artifact_path': '/source', 'artifact_digest': H(1)},
        'targetProgramArtifact': {'artifact_path': '/target', 'artifact_digest': H(2)},
        'attempts': [{'attemptArtifactId': 'attempt', 'translationArtifact': artifacts.context_payload(args['translation_artifact']),
            'validation': {'layers': [{'level': 'L2', 'status': 'verified',
                'evidenceIdentity': H(3), 'detail': '{}'}]}}]}
    # The separately tested original provider reader owns closure ingress in
    # this unit test; the test targets request binding and execution readback.
    fragment = SimpleNamespace(provider_evidence_index={'fixture': True},
        status=SimpleNamespace(value='verified'), evidence_identity=H(3))
    monkeypatch.setattr(L2FragmentResult, 'from_dict', classmethod(lambda cls, value: fragment))
    # Current manifest/plan binding has its own adversarial integration tests.
    monkeypatch.setattr(bridge, 'check_typed_l2_plan', lambda *args: None)
    record = {'providerId': shell.PROVIDER, 'providerDefinition': provider,
              'reportedResult': artifacts.raw_result(retained)}
    monkeypatch.setattr(artifacts, 'read_provider_evidence', lambda *a, **k: (deepcopy(record),))
    invocations = []
    def readback(config, *, readback=False):
        assert readback is True
        invocations.append(config)
        return lambda **kw: retained
    monkeypatch.setattr(operand, 'build_auto_l2_operand_validator', readback)
    bridge.check_typed_l2_records(result, request, work)
    assert len(invocations) == 1
    record['reportedResult']['evidenceIdentity'] = H(9)
    with pytest.raises(ValueError, match='EXECUTION_REDERIVATION'):
        bridge.check_typed_l2_records(result, request, work)
    record['reportedResult'] = artifacts.raw_result(retained)
    record['providerDefinition'] = deepcopy(provider)
    record['providerDefinition']['config']['targetDigest'] = H(9)
    with pytest.raises(ValueError, match='PROVIDER_REQUEST_MISMATCH'):
        bridge.check_typed_l2_records(result, request, work)


def test_unexecuted_l2_preserves_failed_build_records_without_programs(tmp_path):
    from types import SimpleNamespace
    from riscv2x86_py import native_original_evaluation as bridge
    request = SimpleNamespace(runtime_registry_template={'validators': {'L2': {
        'type': 'requirement-driven', 'config': {'providers': [
            {'config': {'typedProjectEntry': {'specPath': '/spec'}}}]}}}})
    result = {'sourceProgramArtifact': None, 'targetProgramArtifact': None,
              'attempts': [{'validation': None}]}
    bridge.check_typed_l2_records(result, request, tmp_path)
    result['attempts'][0]['validation'] = {'layers': [{'level': 'L1', 'status': 'failed'}]}
    bridge.check_typed_l2_records(result, request, tmp_path)
    result['attempts'][0]['validation']['layers'].append({'level': 'L2'})
    request.source_root = str(tmp_path)
    request.source_relative_path = request.target_relative_path = 'input.i'
    request.translated_report = request.attempt_archive = str(tmp_path / 'report.json')
    with pytest.raises(ValueError, match='PROGRAM_ARTIFACT_REQUIRED'):
        bridge.check_typed_l2_records(result, request, tmp_path)
