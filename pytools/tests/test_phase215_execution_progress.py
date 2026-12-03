"""Original execution scheduling and conservative guard/intent boundaries.

Host-compiler fixtures own frontend ingress; they do not certify GMP ABI, L3
properties or a real RISC-V run. Original scheduling/checkers are exercised.
"""
from copy import deepcopy
from pathlib import Path

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_instance_applicability as guards
from riscv2x86_py import native_inventory_tasks as tasks
from riscv2x86_py import native_project_intent as intent
from riscv2x86_py import native_project_l2 as l2
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import native_api_campaign as campaign
from riscv2x86_py import native_api_corpus as corpus
from riscv2x86_py import native_project_inventory as inventory
from riscv2x86_py import evaluation
from .test_native_integer_translation import MODEL, literal, binary, variable
from .test_phase210_original_assessment import formal_fixture
from .test_phase209_api_preflight import preflight_fixture
from .test_native_api_campaign import api_campaign
from .test_native_original_api import native_pair
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured
from .test_l3_intent_requirements import profile, finding
from .test_native_instance_erasure import experiment


@pytest.mark.parametrize('operator,left,expected', [('&&', 0, False), ('||', 1, True)])
def test_short_circuit_does_not_demand_an_unevaluated_query(operator, left, expected):
    call = {'kind': 'CallExpr', 'type': {'qualType': 'int'}}
    assert guards.guard_value(binary(operator, literal(left), call, 'int'), [], {}, MODEL) is expected


@pytest.mark.parametrize('operator,left', [('&&', 1), ('||', 0)])
def test_evaluated_unknown_call_and_runtime_operand_still_require_proof(operator, left):
    for right in ({'kind': 'CallExpr', 'type': {'qualType': 'int'}}, variable('runtime')):
        with pytest.raises((ValueError, KeyError)):
            guards.guard_value(binary(operator, literal(left), right, 'int'), [], {}, MODEL)


def test_short_circuit_unknown_left_is_never_discarded():
    with pytest.raises(ValueError):
        guards.guard_value(binary('&&', variable('runtime'), literal(0), 'int'), [], {}, MODEL)


def test_original_unsigned_term_semantics_wrap_and_shift():
    mul = binary('*', literal(2**64-1, 'unsigned long'), literal(2, 'unsigned long'), 'unsigned long')
    cond = binary('==', mul, literal(2**64-2, 'unsigned long'), 'int')
    assert guards.guard_value(cond, [], {}, MODEL)
    shift = binary('>>', literal(16, 'unsigned long'), literal(4), 'unsigned long')
    assert guards.guard_value(binary('==', shift, literal(1, 'unsigned long'), 'int'), [], {}, MODEL)
    bad = binary('>>', literal(16, 'unsigned long'), literal(64), 'unsigned long')
    with pytest.raises(ValueError): guards.guard_value(bad, [], {}, MODEL)


def test_original_branch_hint_value_contract_does_not_claim_prediction():
    from .test_original_source_applicability import tree
    ast, _, _ = tree()
    call = deepcopy(ast['inner'][0]['inner'][0]['inner'][0]['inner'][0])
    call['type'] = {'qualType': 'long'}
    call['inner'][0]['inner'][0]['referencedDecl']['name'] = '__builtin_expect'
    call['inner'][1:] = [literal(0, 'long'), literal(1, 'long')]
    assert guards.guard_value(call, [], {}, MODEL) is False
    call['inner'][0]['inner'][0]['referencedDecl']['name'] = 'ordinary_function'
    with pytest.raises(ValueError): guards.guard_value(call, [], {}, MODEL)


def test_missing_seed_intent_is_explicit_and_does_not_infer_none():
    manifest, routing, descriptor = intent.contracts({'findings': [finding('f')]}, 'environment')
    assert manifest['requirements'][0]['intentKind'] == 'unknown'
    assert routing['status'] == 'intent-missing' and routing['missingIntentFindingIds']
    assert descriptor is None and not routing['L3Requested']


def test_explicit_none_is_not_reported_as_missing_intent():
    from riscv2x86_py.l3_intent_requirements import _hash
    raw = profile('f', 'memory_access', dimension='access_pattern')
    raw.update(intentKind='none', experimentClasses=[], requiredProperties=[],
               sourceCapabilities=[], targetCapabilities=[], approvedTargetRelationIdentity='')
    raw['profileIdentity'] = _hash({k: v for k, v in raw.items() if k != 'profileIdentity'})
    _, routing, descriptor = intent.contracts({'findings': [finding('f', raw)]}, 'env')
    assert routing['status'] == 'explicit-no-L3-intent'
    assert not routing['missingIntentFindingIds'] and descriptor is None


def test_declared_intent_requests_original_L3_even_without_a_provider():
    value = {'findings': [finding('f', profile('f', 'memory_access', dimension='access_pattern'))]}
    _, routing, descriptor = intent.contracts(value, 'environment')
    assert routing['L3Requested'] and descriptor['type'] == 'l3-capability-provider-registry'
    assert descriptor['config']['providers'] == []
    assert descriptor['config']['sourceCapabilities'] == []
    assert not routing['semanticApproval']
    value['findings'][0]['l3IntentProfile']['complete'] = False
    # Re-seal the ORIGINAL intent schema, not a forged validator pass.
    from riscv2x86_py.l3_intent_requirements import _hash
    p = value['findings'][0]['l3IntentProfile']
    p['profileIdentity'] = _hash({k: v for k, v in p.items() if k != 'profileIdentity'})
    assert intent.contracts(value, 'environment')[1]['L3Requested']


def test_explicit_registry_is_checked_for_environment_and_original_owner(tmp_path):
    report = {'findings': [finding('f', profile('f', 'memory_access', dimension='access_pattern'))]}
    _, _, descriptor = intent.contracts(report, 'environment')
    path = tmp_path / 'registry.json'; project.write(path, descriptor)
    assert intent.contracts(report, 'environment', path)[2] == descriptor
    with pytest.raises(ValueError, match='ENVIRONMENT_OR_OWNER'):
        intent.contracts(report, 'foreign', path)
    descriptor['type'] = 'command'; project.write(path, descriptor)
    with pytest.raises(ValueError, match='ENVIRONMENT_OR_OWNER'):
        intent.contracts(report, 'environment', path)


def test_original_request_requests_L3_and_checks_its_companions(toy_project, monkeypatch):
    root, _, spec, _ = toy_project
    run = d.read(spec['run']['path']); translated = d.read(run['translation']['path'])
    report = root / 'intent-report.json'
    project.write(report, {'findings': [finding('f', profile('f', 'performance_trend', dimension='performance_trend'))]})
    translated.update(report=d.snapshot(report), attemptArchive={'path': '/fixture/archive.json'})
    project.write(run['translation']['path'], translated)
    run['translation'] = d.snapshot(run['translation']['path']); project.write(spec['run']['path'], run)
    spec['run'] = d.snapshot(spec['run']['path'])
    spec['profiles']['source']['compile']['flags'] += ['-march=rv64gc', '-mabi=lp64d']
    spec['python'] = d.snapshot(__import__('sys').executable)
    path = root / 'spec.json'; project.write(path, spec)
    monkeypatch.setattr(project.route, 'check_run', lambda path: run)
    req = project.request(path, root / 'intent-contracts')
    assert d.read(req.parent / 'validation-plan.json')['profile'] == 'microarch'
    assert 'L3' in d.read(req)['runtimeRegistryTemplate']['validators']
    companion = req.parent / 'l3-requirements.json'
    companion.write_bytes(companion.read_bytes() + b' ')
    with pytest.raises(ValueError, match='REQUEST_REDERIVATION'):
        project.check_request(req, path)


def test_native_L3_manifest_uses_checked_original_ingress_only(tmp_path, monkeypatch):
    from types import SimpleNamespace
    request = SimpleNamespace(runtime_registry_template={'validators': {'L3': {}}})
    report = tmp_path / 'report.json'; project.write(report, {'findings': [finding('f')]})
    monkeypatch.setattr(evaluation, '_native_l2_requirements', lambda *a: None)
    assert evaluation._native_l3_requirements(request, report) is None
    monkeypatch.setattr(evaluation, '_native_l2_requirements', lambda *a: {'fixture': 'checked-native'})
    assert evaluation._native_l3_requirements(request, report)['requirements'][0]['intentKind'] == 'unknown'
    assert evaluation._native_l3_requirements(object(), report) is None


def test_inventory_exports_original_tasks_without_dropping_excluded_or_unconfigured(formal_fixture):
    config, dom, basis, root, _, _ = formal_fixture
    pre = root / 'preflight'
    campaign.execute(config, dom, [0], [basis], pre, stop_after='preflight')
    inv = root / 'inventory.json'; inventory.acquire([pre / 'preflight.json'], inv)
    out = root / 'task-selection'; value = tasks.acquire(inv, out)
    assert value['plannedTaskCount'] == 1 and value['unconfiguredFindingCount'] == 1
    assert tasks.check(out / 'selection.json') == value
    result = corpus.execute(out / 'tasks.json', root / 'batch', evaluate=True)
    assert result['taskStatuses'] == ['source-excluded-evaluated-inconclusive']
    assert result['records'][0]['assessment'] is not None
    manifest = d.read(out / 'tasks.json'); manifest['tasks'][0]['functionAstPath'] = [99]
    project.write(out / 'tasks.json', manifest)
    with pytest.raises(ValueError, match='REDERIVATION'):
        tasks.check(out / 'selection.json')


def test_live_registered_contract_is_executed_by_original_corpus(formal_fixture):
    config, dom, basis, root, _, facts = formal_fixture
    for row in facts['instances']: row['sourceGuardClassification'] = 'unknown'
    pre = root / 'live-preflight'
    campaign.execute(config, dom, [0], [basis], pre, stop_after='preflight')
    inv = root / 'live-inventory.json'; inventory.acquire([pre / 'preflight.json'], inv)
    out = root / 'live-selection'; tasks.acquire(inv, out)
    value = corpus.execute(out / 'tasks.json', root / 'live-corpus', evaluate=True)
    assert value['records'][0]['result'] is not None
    assert value['records'][0]['assessment'] is not None
    assert value['runtimeObservedTaskCount'] == 1
    assert value['taskStatuses'] == ['evaluated-inconclusive']
    assert corpus.check_progress(root / 'live-corpus/progress.json') == value
    assert not value['semanticApproval']


def test_batch_pins_and_forwards_each_tasks_own_L3_registry(formal_fixture, monkeypatch):
    from riscv2x86_py import native_api_assessment as assessment
    config, dom, basis, root, _, _ = formal_fixture
    registry = root / 'seed-registry.json'; project.write(registry, {'fixture': 'upstream-owned'})
    source = root / 'tasks-with-intent.json'
    project.write(source, {'schemaVersion': corpus.INPUT, 'tasks': [{
        'taskId': 'seed', 'configuration': str(config), 'domain': str(dom),
        'functionAstPath': [0], 'assumptionSources': [str(basis)], 'l3Registry': str(registry)}]})
    with pytest.raises(ValueError, match='L3_REQUIRES_FORMAL'):
        corpus.make_plan(source)
    real = assessment.acquire; seen = []
    def acquire(*args, **kwargs):
        seen.append(kwargs['l3_registry']); return real(*args, **kwargs)
    monkeypatch.setattr(assessment, 'acquire', acquire)
    out = root / 'intent-batch'; value = corpus.execute(source, out, evaluate=True)
    assert seen == [str(registry)]
    assert value['records'][0]['assessment'] is not None
    assert corpus.check_progress(out / 'progress.json') == value
    project.write(registry, {'fixture': 'changed'})
    with pytest.raises(ValueError): corpus.check_progress(out / 'progress.json')


def test_same_erasure_subject_reuses_commands_but_rechecks_changed_object(tmp_path, monkeypatch):
    from riscv2x86_py import native_instance_erasure as erasure
    backend, f, disposition = experiment(tmp_path)
    calls = []; command = project.command
    def capture(*a, **kw): calls.append(a[0]); return command(*a, **kw)
    monkeypatch.setattr(project, 'command', capture)
    root = tmp_path / 'shared-erasure'
    a = erasure.inspect(backend, f, disposition, root)
    assert a['objectErasureInvariant'] and len(calls) == 2
    assert erasure.inspect(backend, f, disposition, root) == a and len(calls) == 2
    (root / 'source/input.o').write_bytes(b'changed')
    assert not erasure.inspect(backend, f, disposition, root)['objectErasureInvariant']
    assert len(calls) == 2


def test_registry_shares_only_dimension_independent_compiler_diagnostics():
    config = {'schemaVersion': 'riscv2x86.auto-l2-operand-runner.v1',
              'workDirectory': '/work', 'replayDirectory': '/replay',
              'compilerEliminationDirectory': '/compiler-facts'}
    rows = l2.registry_descriptor(config, ['f'], '/requirements', '/report', '/resolved')['config']['providers']
    assert rows[0]['config']['compilerEliminationDirectory'] == rows[1]['config']['compilerEliminationDirectory']
    assert rows[0]['config']['workDirectory'] != rows[1]['config']['workDirectory']
    assert rows[0]['config']['replayDirectory'] != rows[1]['config']['replayDirectory']
