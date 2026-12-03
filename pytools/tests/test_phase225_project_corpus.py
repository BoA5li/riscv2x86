"""Whole-context scheduling through original producers; fixture ingress is explicit.

These tests prove orchestration, scope and anti-forgery behavior, not GMP
semantics. Original RV64/QEMU integration runs in its existing workflow.
"""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path

import pytest

from riscv2x86_py import native_project_corpus as batch
from riscv2x86_py import native_project_campaign as campaign_module
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.project_acquisition import publish
from .test_native_project_campaign import campaign
from .test_native_project_diagnostic import diagnostic


@pytest.fixture
def roster(diagnostic, monkeypatch):
    root, diag, calls, fail = diagnostic
    base = diag['basePlan']; producer = campaign_module.route.run
    def run(*args, **kwargs):
        producer(*args, **kwargs)
        folder = Path(args[1]); report = folder / 'report.json'
        project.write(report, {'findings': [
            {'fragment': {'id': 'one'}, 'translationOutcome': 'emitted',
             'physicalEditBinding': {'instanceBindingIdentity': 'instance-one'}},
            {'fragment': {'id': 'two'}, 'translationOutcome': 'unsupported'},
        ]})
        translated = d.read(folder / 'translation.json')
        translated['report'] = d.snapshot(report)
        project.write(folder / 'translation.json', translated)
        value = d.read(folder / 'result.json')
        value['translation'] = d.snapshot(folder / 'translation.json')
        project.write(folder / 'result.json', value)
    monkeypatch.setattr(campaign_module.route, 'run', run)
    config = root / 'configuration.json'; project.write(config, base)
    manifest = root / 'roster.json'
    batch.create_manifest([config], manifest, corpus_id='fixture-roster')
    return root, config, manifest, calls, fail, base


def add_context(roster):
    root, config, manifest, calls, fail, base = roster
    cases = deepcopy(base['cases']); cases[0]['arguments'] = ['another-input']
    other = campaign_module.make_plan(base['bundle']['path'], base['targetPlan']['path'],
        [r['path'] for r in base['sourceRecords']], qemu=base['qemu']['path'],
        runtime_prefix=base['runtimePrefix'], cases=cases,
        ghidra_install_dir=base['ghidraInstallDir'])
    second = root / 'second.json'; project.write(second, other)
    raw = d.read(manifest)
    raw['contexts'].append({'contextId': 'second-context', 'configuration': str(second)})
    project.write(manifest, raw)
    return second


def test_project_without_api_domain_runs_original_translation_cases_and_formal(roster):
    root, _, manifest, calls, _, _ = roster
    value = batch.execute(manifest, root / 'batch')
    assert value['contextStatuses'] == ['evaluated-inconclusive']
    assert value['allConfiguredStagesCompleted'] and value['workflowAccounted']
    assert value['discoveredFindingCount'] == 2
    assert value['translationOutcomeCounts'] == {'emitted': 1, 'unsupported': 1}
    assert value['discoveryCompleteForRegisteredContexts']
    assert not value['apiEvaluationConfigured']
    assert not value['upstreamCorpusCompletenessVerified']
    assert not value['semanticApproval']
    assert calls.count('original') == 1  # Formal continuation reuses original prefix.
    assert calls[-2:] == ['request', 'evaluation']
    assert batch.check(root / 'batch/progress.json') == value


def test_inconclusive_formal_is_terminal_and_resume_never_retries_to_pass(roster):
    root, _, manifest, calls, _, _ = roster
    value = batch.execute(manifest, root / 'batch'); count = len(calls)
    assert batch.execute(manifest, root / 'batch', resume=True) == value
    assert len(calls) == count


def test_all_declared_cases_run_even_when_configuration_was_diagnostic(roster):
    root, _, manifest, calls, _, base = roster
    cases = deepcopy(base['cases'])
    second = deepcopy(cases[0]); second['caseId'] += '-second'; cases.append(second)
    base = campaign_module.make_plan(base['bundle']['path'], base['targetPlan']['path'],
        [r['path'] for r in base['sourceRecords']], qemu=base['qemu']['path'],
        runtime_prefix=base['runtimePrefix'], cases=cases,
        ghidra_install_dir=base['ghidraInstallDir'])
    from riscv2x86_py import native_project_diagnostic as diag
    historical = root / 'selected.json'; project.write(historical, diag.make_plan(base, [0]))
    raw = d.read(manifest); raw['contexts'][0]['configuration'] = str(historical)
    project.write(manifest, raw)
    value = batch.execute(manifest, root / 'batch')
    facts = value['contexts'][0]['diagnostic']
    assert facts['selectedCaseIndices'] == [0, 1]
    assert facts['observedCaseCount'] == 2
    assert 'case-000001' in calls


def test_unused_machine_inventory_does_not_block_finite_execution_corpus(roster):
    root, _, manifest, calls, fail, _ = roster
    fail['machine-inventory'] = 1
    value = batch.execute(manifest, root / 'batch')
    assert value['contextStatuses'] == ['evaluated-inconclusive']
    assert value['workflowAccounted'] and value['allConfiguredStagesCompleted']
    assert 'machine-inventory' not in calls
    view = value['contexts'][0]
    assert view['diagnostic']['observedCaseCount'] == 1
    assert view['formal']['evaluationStatus'] == 'inconclusive'
    assert calls[-2:] == ['request', 'evaluation']


def test_failed_context_does_not_stop_another_project_configuration(roster):
    root, _, manifest, calls, fail, _ = roster
    add_context(roster); fail['project'] = 1
    value = batch.execute(manifest, root / 'batch')
    assert value['plannedContextCount'] == 2
    assert value['contextStatuses'] == ['blocked', 'evaluated-inconclusive']
    assert value['workflowAccounted']
    assert not value['discoveryCompleteForRegisteredContexts']
    assert value['discoveredFindingCount'] == 2


def test_explicit_budget_keeps_unstarted_context_and_resume_runs_remaining(roster):
    root, _, manifest, calls, _, _ = roster
    add_context(roster)
    first = batch.execute(manifest, root / 'batch', max_contexts=1)
    assert first['contextStatuses'] == ['evaluated-inconclusive', 'not_run']
    assert not first['workflowAccounted']
    final = batch.execute(manifest, root / 'batch', resume=True)
    assert final['contextStatuses'] == ['evaluated-inconclusive'] * 2
    assert calls.count('original') == 2


def test_interrupted_child_is_not_promoted_from_orphan_files(roster, monkeypatch):
    root, _, manifest, calls, _, _ = roster
    run = campaign_module.route.run
    def interrupt(*args, **kwargs):
        run(*args, **kwargs)
        raise KeyboardInterrupt('after original file publication')
    monkeypatch.setattr(campaign_module.route, 'run', interrupt)
    with pytest.raises(KeyboardInterrupt):
        batch.execute(manifest, root / 'batch')
    state = batch.check(root / 'batch/progress.json')
    assert state['contextStatuses'] == ['interrupted']
    monkeypatch.setattr(campaign_module.route, 'run', run)
    value = batch.execute(manifest, root / 'batch', resume=True)
    assert value['records'][0]['attempt'] == 1
    assert calls.count('original') == 2


@pytest.mark.parametrize('kind', ['rename', 'alias'])
def test_duplicate_context_cannot_inflate_denominator(roster, kind):
    root, config, manifest, _, _, _ = roster
    raw = d.read(manifest); other = str(config)
    if kind == 'alias':
        alias = root / 'alias.json'; alias.symlink_to(config); other = str(alias)
    raw['contexts'].append({'contextId': 'renamed', 'configuration': other})
    project.write(manifest, raw)
    with pytest.raises(ValueError, match='DUPLICATE_CONFIGURATION'):
        batch.make_plan(manifest)


def test_resealed_progress_cannot_drop_findings_or_invent_completion(roster):
    root, _, manifest, _, _, _ = roster
    batch.execute(manifest, root / 'batch')
    path = root / 'batch/progress.json'; value = d.read(path); value.pop('stateIdentity')
    value['discoveredFindingCount'] = 1; publish(path, value)
    with pytest.raises(ValueError, match='PROGRESS_REDERIVATION_MISMATCH'):
        batch.check(path)


def test_resealed_context_cannot_drop_an_original_finding(roster):
    root, _, manifest, _, _, _ = roster
    value = batch.execute(manifest, root / 'batch')
    path = Path(value['records'][0]['result']['path'])
    child = d.read(path); child.pop('contextResultIdentity'); child['view']['findings'].pop()
    project.write(path, d.seal(child, 'contextResultIdentity'))
    with pytest.raises(ValueError, match='CONTEXT_REDERIVATION_MISMATCH'):
        batch.check_context(path, batch.make_plan(manifest), 0)


def test_changed_input_prevents_resume_before_running_more_tools(roster):
    root, _, manifest, calls, _, base = roster
    batch.execute(manifest, root / 'batch'); count = len(calls)
    Path(base['bundle']['path']).write_text('changed')
    with pytest.raises(ValueError):
        batch.execute(manifest, root / 'batch', resume=True)
    assert len(calls) == count


def test_unknown_acquisition_exception_is_recorded_and_other_context_runs(roster, monkeypatch):
    root, _, manifest, _, _, _ = roster
    add_context(roster); acquire = batch.acquire_context
    def broken(folder, plan_path, plan, index):
        if index == 0: raise RuntimeError('fixture unexpected acquisition failure')
        return acquire(folder, plan_path, plan, index)
    monkeypatch.setattr(batch, 'acquire_context', broken)
    value = batch.execute(manifest, root / 'batch')
    assert value['contextStatuses'] == ['blocked', 'evaluated-inconclusive']
    assert value['records'][0]['failure'] is not None
    assert value['contexts'][0]['contextId'] == 'second-context'


def test_api_tasks_must_belong_to_registered_configuration(roster, monkeypatch):
    root, _, manifest, _, _, base = roster
    raw = d.read(manifest); api_file = root / 'api.json'; project.write(api_file, {})
    raw['apiManifest'] = str(api_file); project.write(manifest, raw)
    another = deepcopy(base); another['campaignPlanIdentity'] = 'other-configuration'
    monkeypatch.setattr(batch.api_corpus, 'make_plan', lambda *a, **k: {
        'tasks': [{'campaignPlan': {'configuration': {'path': 'foreign'}}}]})
    original = batch.base_configuration
    monkeypatch.setattr(batch, 'base_configuration',
        lambda p: (another, {}) if p == 'foreign' else original(p))
    with pytest.raises(ValueError, match='API_CONTEXT_NOT_REGISTERED'):
        batch.make_plan(manifest)


def test_cli_exposes_batch_and_original_independent_checker(roster, capsys):
    root, _, manifest, _, _, _ = roster
    path = Path(__file__).resolve().parents[2] / 'experiment/automate_native_project.py'
    spec = importlib.util.spec_from_file_location('phase225_cli', path)
    cli = importlib.util.module_from_spec(spec); spec.loader.exec_module(cli)
    assert cli.main(['project-corpus', '--manifest', str(manifest), '--output', str(root / 'batch')]) == 1
    assert cli.main(['check', '--input', str(root / 'batch/progress.json')]) == 0
    assert json.loads(capsys.readouterr().out.splitlines()[-1])['workflowAccounted']


def test_scoped_evidence_is_exposed_without_promoting_formal_layers(roster, monkeypatch):
    root, _, manifest, _, _, _ = roster
    evaluate = campaign_module.evaluation.acquire
    def scoped(*args, **kwargs):
        value = evaluate(*args, **kwargs)
        value['scopedL2Acquisition'] = {'facts': {'attempts': [
            {'status': 'inconclusive', 'reasonCodes': ['L2_TYPED_SOURCE_INSTANCE_EXCLUDED']}]}}
        value['readiness'] = {'requiredLevels': ['L0', 'L1', 'L2']}
        project.write(Path(args[2]) / 'result.json', value)
        return value
    monkeypatch.setattr(campaign_module.evaluation, 'acquire', scoped)
    value = batch.execute(manifest, root / 'batch')
    formal = value['contexts'][0]['formal']
    assert formal['evaluationStatus'] == 'inconclusive'
    assert formal['scopedL2Acquisition']['facts']['attempts'][0]['reasonCodes'] == [
        'L2_TYPED_SOURCE_INSTANCE_EXCLUDED']
    assert not value['semanticApproval']


def test_optional_api_branch_runs_once_with_original_formal_mode(roster, monkeypatch):
    root, config, manifest, _, _, _ = roster
    api_file = root / 'api.json'; project.write(api_file, {'fixture': 'API-ingress'})
    raw = d.read(manifest); raw['apiManifest'] = str(api_file); project.write(manifest, raw)
    api_plan = {'input': d.snapshot(api_file),
                'tasks': [{'campaignPlan': {'configuration': d.snapshot(config)}}]}
    monkeypatch.setattr(batch.api_corpus, 'make_plan', lambda *a, **k: deepcopy(api_plan))
    monkeypatch.setattr(batch.api_corpus, 'check_progress', lambda p: d.read(p))
    called = []
    def execute(path, output, **kwargs):
        called.append(kwargs); output.mkdir()
        project.write(output / 'plan.json', api_plan)
        value = {'plan': d.snapshot(output / 'plan.json'), 'allTasksAccounted': True,
                 'taskStatuses': ['source-excluded-evaluated-inconclusive']}
        project.write(output / 'progress.json', value)
        return value
    monkeypatch.setattr(batch.api_corpus, 'execute', execute)
    value = batch.execute(manifest, root / 'batch')
    assert called == [{'max_tasks': 1, 'resume': False, 'evaluate': True}]
    assert value['apiEvaluationConfigured'] and value['workflowAccounted']
    assert value['api']['taskStatuses'] == ['source-excluded-evaluated-inconclusive']
    assert batch.execute(manifest, root / 'batch', resume=True) == value
    assert len(called) == 1


def test_historical_index_selects_configuration_without_reusing_its_proofs(roster):
    root, config, _, _, _, _ = roster
    raw = d.read(config)
    index = root / 'index.json'
    project.write(index, [{**d.snapshot(config), 'schemaVersion': raw['schemaVersion']}])
    assert batch.configurations_from_index(index) == [str(config)]
    manifest = root / 'from-index.json'
    batch.create_manifest(batch.configurations_from_index(index), manifest,
                          corpus_id='fixture', review_index=index)
    value = batch.execute(manifest, root / 'batch')
    assert value['contextStatuses'] == ['evaluated-inconclusive']
    assert batch.make_plan(manifest)['discoveryIndex'] == d.snapshot(index)


def test_index_aliases_cannot_inflate_context_count(roster):
    root, config, _, _, _, _ = roster
    raw = d.read(config); index = root / 'index.json'
    row = {**d.snapshot(config), 'schemaVersion': raw['schemaVersion']}
    project.write(index, [row, row])
    assert batch.configurations_from_index(index) == [str(config)]


def test_changed_indexed_bytes_are_rejected(roster):
    root, config, _, _, _, _ = roster
    index = root / 'index.json'
    project.write(index, [{**d.snapshot(config), 'schemaVersion': d.read(config)['schemaVersion']}])
    config.write_text('changed')
    with pytest.raises(ValueError):
        batch.configurations_from_index(index)


def test_unsupported_translation_report_stays_in_denominator_without_audit(roster, monkeypatch):
    root, _, manifest, calls, _, base = roster
    producer = campaign_module.route.run
    def unsupported(*args, **kwargs):
        producer(*args, **kwargs)
        folder = Path(args[1]); prepared = d.read(folder / 'input.json')
        prepared['bundle'] = base['bundle']; project.write(folder / 'input.json', prepared)
        translated = d.read(folder / 'translation.json')
        translated.update(input=d.snapshot(folder / 'input.json'),
                          command={'returnCode': 1}, attemptOutcomes=['emitted', 'unsupported'])
        (folder / 'translation').mkdir()
        project.write(folder / 'translation/result.json', translated)
        raise RuntimeError('fixture original translation incomplete')
    monkeypatch.setattr(campaign_module.route, 'run', unsupported)
    # Ingress fixture only. Production uses check_translation/check_input.
    monkeypatch.setattr(campaign_module.route, 'check_translation', d.read)
    monkeypatch.setattr(campaign_module.route, 'check_input', d.read)
    value = batch.execute(manifest, root / 'batch')
    assert value['contextStatuses'] == ['translation-incomplete']
    assert value['discoveredFindingCount'] == 2
    assert value['translationOutcomeCounts'] == {'emitted': 1, 'unsupported': 1}
    assert value['discoveryCompleteForRegisteredContexts']
    assert value['contexts'][0]['formal'] is None
    assert 'evaluation' not in calls
    assert not value['allConfiguredStagesCompleted']
    assert batch.check(root / 'batch/progress.json') == value
