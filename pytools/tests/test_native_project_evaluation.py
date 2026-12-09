"""Actual native capture/relink/comparison; no claim of real cross-ISA GMP proof."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest
from riscv2x86_py import native_project_evaluation as p
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_original_evaluation as evaluation
from riscv2x86_py.project_compile_context import derive
from riscv2x86_py.translation_validation import ProgramArtifact, ValidationLevel
from riscv2x86_py.validation_status import ValidationStatus
from .test_native_captured_deployment import captured


def test_replay_compile_context_uses_explicit_environment_without_shell_changes(captured, monkeypatch):
    _, _, plan = captured
    action = plan['originalObjectProducer']
    env = action['observedCompileInputs']['searchEnvironment']
    monkeypatch.setenv('CPATH', '/unrelated-current-shell')
    assert not derive(action)['inspectionReady']
    ctx = derive(action, environment=env)
    assert ctx['inspectionReady']
    assert os.environ['CPATH'] == '/unrelated-current-shell'
    prof = p.compile_profile(action)
    assert '-fPIC' in prof['flags'] and prof['flags'][:2] == ['-x', 'cpp-output']
    assert not any(a.startswith('-I') for a in prof['flags'])


@pytest.mark.parametrize('seed', [0, 1, -1, 2**64, True])
def test_gmp_entropy_and_invalid_seed_not_treated_as_fixed(seed):
    with pytest.raises(ValueError): p.gmp_cases([seed], 1000)


def test_explicit_gmp_seed_and_repetition_contract():
    cases = p.gmp_cases([42, 43], 1000)
    assert cases[0]['environmentOverrides']['GMP_CHECK_RANDOMIZE'] == '42'
    assert cases[0]['environmentOverrides']['GMP_CHECK_REPFACTOR'] == '1'
    assert cases[0]['arguments'] == ['1000']
    with pytest.raises(ValueError): p.gmp_cases([42, 42], 1)


@pytest.mark.parametrize('key', ['LD_PRELOAD', 'LD_LIBRARY_PATH', 'QEMU_LD_PREFIX', 'PATH', 'GLIBC_TUNABLES'])
def test_cases_cannot_override_runtime_identity(key):
    with pytest.raises(ValueError):
        p.validate_cases([{'caseId': 'case', 'arguments': [], 'expectedExitCodes': [0], 'environmentOverrides': {key: 'changed'}}])


@pytest.fixture
def toy_project(captured, monkeypatch):
    root, build, plan = captured
    source = build / 'frozen.i'; source.write_text('int value(void){return 0;}\n')
    # Original-candidate ingress is a fixture. Real compiler, ELF and linking
    # below exercise the adapter only, not RISC-V semantics or proof approval.
    inp = root / 'prepared.json'; p.write(inp, {'source': d.snapshot(source)})
    manifest = root / 'manifest.json'; p.write(manifest, {'edits': [{'relativePath': 'input.i', 'afterFileDigest': d.digest(source)}]})
    translated = root / 'translated.json'; p.write(translated, {'candidateManifest': d.snapshot(manifest)})
    run = root / 'run.json'; p.write(run, {'input': d.snapshot(inp), 'translation': d.snapshot(translated)})
    prof = {'library': plan['library'], 'entry': plan['entry'], 'object': plan['originalObject'],
            'compile': p.compile_profile(plan['originalObjectProducer']),
            'entryLibraryPositions': plan['entryLibraryPositions'], 'environment': plan['environment'], 'machine': 62}
    spec = {'projectEvaluationIdentity': 'fixture-project', 'run': d.snapshot(run),
            'profiles': {'source': deepcopy(prof), 'target': deepcopy(prof)},
            'qemu': {'path': '/usr/bin/env'}, 'runtimePrefix': str(root),
            'sourceLoader': d.snapshot(d.parse((build / 'test-program').read_bytes())['interpreter']),
            'targetLoader': d.snapshot(d.parse((build / 'test-program').read_bytes())['interpreter']),
            'cases': [{'caseId': 'default', 'arguments': [], 'expectedExitCodes': [0], 'environmentOverrides': {}}],
            'timeoutSeconds': 30, 'gaps': ['THREE_COMPILE_CONTEXT_REFINEMENT_REQUIRED', *p.GAPS]}
    p.write(root / 'project.json', spec)
    monkeypatch.setattr(p, 'check', lambda path: spec)
    output = root / 'artifacts'; output.mkdir()
    records = {}
    for side in ('source', 'target'):
        records[side] = p.build_side('fixture', side, source, output / side)
    programs = {side: ProgramArtifact(side, row['program']['path'], 'executable', row['program']['digest'])
                for side, row in records.items()}
    return root, build, spec, programs


def test_real_rebuild_preserves_duplicate_library_operands_and_historical_artifacts(toy_project):
    root, build, spec, programs = toy_project
    record = p.build_record(programs['target'], spec, 'target')
    command = d.read(root / 'artifacts/target.project/entry/execution.json')['arguments']
    assert len(spec['profiles']['target']['entryLibraryPositions']) == 2
    for pos in spec['profiles']['target']['entryLibraryPositions']:
        assert command[pos] == record['library']['path']
    assert subprocess.run([programs['target'].artifact_path]).returncode == 0
    assert subprocess.run([str(build / 'test-program')]).returncode == 3
    assert not any('fixture-project' in str(a) for a in command)


def test_build_record_rejects_current_artifact_mutation(toy_project):
    _, _, spec, programs = toy_project
    Path(programs['target'].artifact_path).write_bytes(b'changed')
    with pytest.raises(ValueError): p.build_record(programs['target'], spec, 'target')


def test_l1_collects_both_processes_with_original_comparator_and_cannot_approve(toy_project, monkeypatch):
    root, _, spec, programs = toy_project
    # Exercise real native commands for both sides; QEMU route itself is not
    # available here. Do not change production source launcher requirements.
    from riscv2x86_py import native_experiment_driver as driver
    original_command = driver.command
    def command(argv, *args):
        if argv[:2] == ['/usr/bin/env', '-L']: argv = argv[3:]
        return original_command(argv, *args)
    monkeypatch.setattr(driver, 'command', command)
    f = p.factory({'specPath': str(root / 'project.json'), 'workDirectory': str(root / 'observed'), 'level': 'L1'})
    result = f(level=ValidationLevel.L1, source_program_artifact=programs['source'],
               target_program_artifact=programs['target'])
    assert result.status is ValidationStatus.INCONCLUSIVE
    detail = json.loads(result.detail)
    assert not detail['observations']['mismatches']
    assert set(detail['reasonCodes']) == set(spec['gaps']) - {'CANONICAL_INSTANCE_INSTRUCTION_COVERAGE_REQUIRED', 'PROGRAM_L2_AUTHORITY_REQUIRED', 'INDEPENDENT_PROGRAM_AUDIT_REQUIRED'}
    assert detail['obligationAssessment']['boundedProcessObservableStatus'] == 'observed-match'
    assert len(detail['obligationAssessment']['obligations']) == len(spec['gaps'])
    assert not detail['observations']['semanticApproval']
    assert (root / 'observed/case-000000/source/stdout.log').is_file()
    assert (root / 'observed/case-000000/target/stderr.log').is_file()


def test_request_producer_binds_compiler_interface_l2_without_runtime(toy_project, monkeypatch):
    root, _, spec, _ = toy_project
    run = d.read(spec['run']['path']); translation = d.read(run['translation']['path'])
    report = root / 'request-report.json'; p.write(report, {'findings': []})
    translation.update(report=d.snapshot(report), attemptArchive={'path': '/fixture/archive.json'})
    translation_path = run['translation']['path']; p.write(translation_path, translation)
    run['translation'] = d.snapshot(translation_path)
    run_path = spec['run']['path']; p.write(run_path, run); spec['run'] = d.snapshot(run_path)
    spec['profiles']['source']['compile']['flags'] += ['-march=rv64gc', '-mabi=lp64d']
    spec['python'] = d.snapshot(__import__('sys').executable)
    spec['sourceLoader'] = {'digest': 'fixture-loader'}; spec['qemu']['digest'] = 'fixture-qemu'
    monkeypatch.setattr(p.route, 'check_run', lambda path: run)
    specfile = root / 'project.json'; p.write(specfile, spec)
    request = p.request(specfile, root / 'contracts')
    parsed = evaluation.original.load_evaluation_request(request)
    assert parsed.validation_unit == 'program'
    assert set(parsed.runtime_registry_template['validators']) == {'L0', 'L1', 'L2'}
    from riscv2x86_py import l2_compiler_interface as interface
    assert parsed.runtime_registry_template['validators']['L2'] == interface.descriptor()
    manifest = request.parent / 'l2-requirements.json'
    assert d.read(manifest) == interface.requirements({'findings': []})
    assert '${SOURCE_PATH}' in parsed.source_build.command
    assert parsed.runtime_registry_template['validators']['L0']['type'] == 'original-captured-project'
    assert '${WORK_DIR}' in parsed.runtime_registry_template['validators']['L1']['config']['workDirectory']
    refs, plan = evaluation.contracts(request)
    assert plan.required_levels[-1] is ValidationLevel.L2
    assert refs['projectSpec:L0'] == refs['projectSpec:L1'] == d.snapshot(specfile)
    assert refs['projectCompilerInterfaceRequirements'] == d.snapshot(manifest)
    assert refs['projectCompilerInterfaceReport'] == d.snapshot(report)
    specfile.write_text(specfile.read_text() + ' ')
    with pytest.raises(ValueError): d.verify_snapshot(refs['projectSpec:L0'])


@pytest.mark.parametrize('path', ['', '.'])
def test_missing_request_reports_contract_error_instead_of_reading_directory(path):
    with pytest.raises(ValueError, match='REGULAR_FILE_REQUIRED'): evaluation.contracts(path)


def test_l0_adapter_delegates_full_positional_matrix_without_its_own_pass_rule(toy_project, monkeypatch):
    from riscv2x86_py import l0_manifest_builder, l0_build_matrix
    from riscv2x86_py.translation_validation import ValidationLayerResult
    root, _, spec, programs = toy_project
    seen = {}
    marker = object()
    original_result = ValidationLayerResult(ValidationLevel.L0, ValidationStatus.FAILED, 'original-matrix-evidence')
    def reference(**kwargs):
        seen.update(kwargs)
        assert kwargs['target_link_arguments'].count('{object}') == 1
        assert kwargs['target_link_arguments'].count('{output}') == 1
        assert '-O2' not in kwargs['target_flags_override']
        assert kwargs['target_flags_override'][:2] == ['-x', 'cpp-output']
        assert kwargs['link_kind'] == 'shared_library'
        return marker, programs['source'], programs['target']
    def matrix(value, translation, source, target, **kwargs):
        assert value is marker and translation is marker
        return original_result
    monkeypatch.setattr(l0_manifest_builder, 'build_l0_reference_manifest', reference)
    monkeypatch.setattr(l0_build_matrix, 'run_l0_build_matrix', matrix)
    f = p.factory({'specPath': str(root / 'project.json'), 'workDirectory': str(root / 'matrix'), 'level': 'L0'})
    result = f(level=ValidationLevel.L0, translation_artifact=marker,
               source_program_artifact=programs['source'], target_program_artifact=programs['target'])
    assert result is original_result
    assert l0_manifest_builder.COMPILERS == ('gcc', 'clang')
    assert l0_manifest_builder.OPTIMIZATIONS == ('-O0', '-O2', '-O3')
    assert l0_manifest_builder.SANITIZERS == ('none', 'asan', 'ubsan')


@pytest.mark.parametrize('matched', [True, False])
def test_l0_reference_command_failure_is_recorded_without_matrix_approval(toy_project, monkeypatch, matched):
    from types import SimpleNamespace
    from riscv2x86_py import l0_manifest_builder, l0_build_matrix
    root, _, _, programs = toy_project
    warning = 'original.c:10:2: error: expression result unused [-Werror,-Wunused-value]'

    def run(argv, cwd, timeout):
        return l0_build_matrix.CommandResult(1, stderr=warning)

    def reference(**kwargs):
        l0_manifest_builder._checked(
            ('clang', '-c', '-Werror', str(kwargs['target_path']), '-o', str(root / 'target.o')),
            root, kwargs['timeout'],
            cell='clang-O0-none', stage='compile')

    def baseline(argv, cwd, timeout):
        assert argv[:3] == ['clang', '-fsyntax-only', '-Werror']
        assert Path(argv[-1]).name == 'frozen.i'
        stderr = warning if matched else warning.replace(':10:', ':11:')
        return l0_build_matrix.CommandResult(1, stderr=stderr)

    def matrix(*args, **kwargs):
        pytest.fail('matrix verification requires a complete reference manifest')

    monkeypatch.setattr(l0_manifest_builder, '_run', run)
    monkeypatch.setattr(l0_manifest_builder, 'build_l0_reference_manifest', reference)
    monkeypatch.setattr(l0_build_matrix, '_run', baseline)
    monkeypatch.setattr(l0_build_matrix, 'run_l0_build_matrix', matrix)
    work = root / 'matrix'
    validate = p.factory({'specPath': str(root / 'project.json'),
                          'workDirectory': str(work), 'level': 'L0'})
    result = validate(level=ValidationLevel.L0, translation_artifact=SimpleNamespace(identity='test-translation'),
                      source_program_artifact=programs['source'], target_program_artifact=programs['target'])
    diagnostic = work / 'reference-build-failure.json'
    assert result.status is ValidationStatus.INCONCLUSIVE
    assert result.evidence_identity == d.digest(diagnostic)
    report = json.loads(diagnostic.read_text())
    assert report['matrixVerificationStatus'] == 'not_run'
    assert report['cell'] == 'clang-O0-none'
    assert report['stage'] == 'compile'
    assert report['returnCode'] == 1
    assert report['stderr'] == warning
    probe = report['baselineWarningProbe']
    expected = 'all_reported_errors_reproduced' if matched else 'no_matching_warnings_observed'
    assert probe['status'] == expected
    assert probe['matched'] == ([warning] if matched else [])


def test_compile_producer_ambiguity_does_not_choose_by_source_text(captured):
    _, _, plan = captured
    action = plan['originalObjectProducer']
    chosen, profile = p.producer(plan['library'], [action], action['observedCompileInputs']['sourceDigest'])
    assert chosen == plan['originalObject']
    with pytest.raises(ValueError, match='PRODUCER_AMBIGUOUS'):
        p.producer(plan['library'], [action, deepcopy(action)], profile['sourceDigest'])
    with pytest.raises(ValueError, match='OBJECT_AMBIGUOUS:0'):
        p.producer(plan['library'], [action], 'sha256:' + '0' * 64)


def test_bound_compile_action_selects_only_its_unique_library_position(captured):
    _, _, plan = captured
    action = plan['originalObjectProducer']
    obj = plan['originalObject']
    alternative = dict(obj, resolvedPath=obj['resolvedPath'] + '.other',
                       argumentIndex=obj['argumentIndex'] + 1)
    other = dict(action, actionIdentity='other', observedOutput=alternative)
    library = dict(plan['library'], inputs=[alternative, obj])
    source_digest = action['observedCompileInputs']['sourceDigest']
    with pytest.raises(ValueError, match='OBJECT_AMBIGUOUS:2'):
        p.producer(library, [action, other], source_digest)
    chosen, profile = p.producer(library, [action, other], source_digest,
                                 required_action=action['actionIdentity'])
    assert chosen == obj and profile['action'] == action
    with pytest.raises(ValueError, match='OBJECT_AMBIGUOUS:0'):
        p.producer(library, [action, other], source_digest, required_action='missing')
    with pytest.raises(ValueError, match='PRODUCER_AMBIGUOUS:2'):
        p.producer(library, [action, other, dict(action, actionIdentity='same-output')],
                   source_digest, required_action=action['actionIdentity'])
    duplicate = dict(library, inputs=[obj, dict(obj, argumentIndex=obj['argumentIndex'] + 1)])
    with pytest.raises(ValueError, match='OBJECT_AMBIGUOUS:2'):
        p.producer(duplicate, [action], source_digest, required_action=action['actionIdentity'])


def test_target_variants_require_matching_operation_and_function_symbols(captured, monkeypatch):
    _, _, plan = captured
    first = plan['originalObjectProducer']
    first = d.seal(dict({k: v for k, v in first.items() if k != 'actionIdentity'},
                        arguments=[*first['arguments'], '-DOPERATION_first']), 'actionIdentity')
    obj = plan['originalObject']
    assert p.variant_functions(obj, 62)
    with pytest.raises(ValueError, match='PROJECT_VARIANT_OBJECT_CHANGED'):
        p.variant_functions(dict(obj, digest='stale'), 62)
    other_obj = dict(obj, resolvedPath=obj['resolvedPath'] + '.other',
                     argumentIndex=obj['argumentIndex'] + 1)
    second = dict(first, actionIdentity='second', observedOutput=other_obj,
                  arguments=[*first['arguments'][:-1], '-D', 'OPERATION_second=1'])
    source = dict(first, arguments=[*first['arguments'][:-1], '-D', 'OPERATION_first=1'])
    functions = {243: ['first_entry'], 62: ['first_entry']}
    monkeypatch.setattr(p, 'variant_functions', lambda obj, machine: functions[machine])
    link = dict(plan['library'], inputs=[other_obj, obj])
    source_digest = first['observedCompileInputs']['sourceDigest']
    assert p.producer(link, [first, second], source_digest, variant_of=(obj, source))[0] == obj
    functions[62] = ['wrong_entry']
    with pytest.raises(ValueError, match='PROJECT_TARGET_OPERATION_VARIANT_AMBIGUOUS:0'):
        p.producer(link, [first, second], source_digest, variant_of=(obj, source))
    with pytest.raises(ValueError, match='PROJECT_SOURCE_OPERATION_VARIANT_REQUIRED'):
        p.producer(link, [first, second], source_digest,
                   variant_of=(obj, dict(source, arguments=[*source['arguments'], '-UOPERATION_first'])))
    functions[62] = ['first_entry']
    with pytest.raises(ValueError, match='PROJECT_TARGET_OPERATION_VARIANT_AMBIGUOUS:2'):
        p.producer(link, [first, dict(second, arguments=first['arguments'])],
                   source_digest, variant_of=(obj, source))


def test_discovery_metadata_cannot_relabel_actual_x86_executable_as_riscv(captured, monkeypatch):
    root, _, plan = captured
    receipt = root / 'receipt.json'
    p.write(receipt, {'context': {'sourceDigest': plan['originalObjectProducer']['observedCompileInputs']['sourceDigest']}})
    bundle = root / 'bundle.json'; p.write(bundle, {'nativeInputReceiptPath': str(receipt)})
    monkeypatch.setattr(p.route, 'check_run', lambda path: {'bundle': d.snapshot(bundle)})
    target = root / 'target-plan.json'; p.write(target, plan)
    record = d.read(plan['testRecords']['path'])
    for i, action in enumerate(record['actions']):
        if action['kind'] == 'link':
            action['observedOutput']['elfHeader']['machine'] = 243
            record['actions'][i] = d.seal({k: v for k, v in action.items() if k != 'actionIdentity'}, 'actionIdentity')
    source_records = root / 'spoofed-records.json'; p.write(source_records, record)
    with pytest.raises(ValueError, match='SOURCE_ENTRY_AMBIGUOUS:0'):
        p.freeze('fixture-run', target, [source_records], root / 'not-published.json',
                 qemu='/usr/bin/env', runtime_prefix=root, cases=p.gmp_cases([42], 1))
    assert not (root / 'not-published.json').exists()


def test_cli_rejects_entropy_seed_before_launching_translation(tmp_path, capsys):
    import importlib.util
    import sys
    file = Path(__file__).resolve().parents[2] / 'experiment/automate_native_project.py'
    spec = importlib.util.spec_from_file_location('automate_project_cli', file)
    cli = importlib.util.module_from_spec(spec); spec.loader.exec_module(cli)
    output = tmp_path / 'must-not-exist'
    assert cli.main(['run', '--bundle', 'missing', '--target-plan', 'missing',
        '--source-records', 'missing', '--runtime-prefix', 'missing', '--qemu', sys.executable,
        '--gmp-seeds', '0', '--output', str(output)]) == 2
    assert 'GMP_FIXED_SEEDS' in capsys.readouterr().out
    assert not output.exists()


def test_exit_domain_is_explicit_not_inferred_from_successful_execution():
    value = [{'caseId': 'explicit-seven', 'arguments': [], 'expectedExitCodes': [7], 'environmentOverrides': {}}]
    assert p.validate_cases(value) == value
    for invalid in ([], [True], [256]):
        broken = deepcopy(value); broken[0]['expectedExitCodes'] = invalid
        with pytest.raises(ValueError): p.validate_cases(broken)
    missing = deepcopy(value); del missing[0]['expectedExitCodes']
    with pytest.raises(ValueError): p.validate_cases(missing)


def test_resealed_receipt_cannot_bind_an_unrelated_input_or_command(toy_project):
    root, build, spec, programs = toy_project
    file = root / 'artifacts/target.project/result.json'
    value = d.read(file)
    value['input'] = d.snapshot(build / 'main.c')
    p.write(file, d.seal({k: v for k, v in value.items() if k != 'projectBuildIdentity'}, 'projectBuildIdentity'))
    with pytest.raises(ValueError, match='BUILD_BINDING_MISMATCH'):
        p.build_record(programs['target'], spec, 'target')


def test_record_checker_rederives_ordered_commands_not_only_program_hash(toy_project):
    root, _, spec, programs = toy_project
    log = root / 'artifacts/target.project/entry/execution.json'
    value = d.read(log); value['arguments'].append('-unexpected-link-option')
    p.write(log, value)
    with pytest.raises(ValueError, match='BUILD_EXECUTION_MISMATCH:entry'):
        p.build_record(programs['target'], spec, 'target')


def test_declared_nonzero_exit_is_not_a_budget_failure(toy_project, monkeypatch):
    root, build, spec, _ = toy_project
    # Identical native baseline programs are a process-comparator fixture only.
    artifact = ProgramArtifact('baseline', str(build / 'test-program'), 'executable', d.digest(build / 'test-program'))
    spec['cases'][0]['expectedExitCodes'] = [3]
    from riscv2x86_py import native_experiment_driver as driver
    execute = driver.command
    def native(argv, *args):
        return execute(argv[3:] if argv[:2] == ['/usr/bin/env', '-L'] else argv, *args)
    monkeypatch.setattr(driver, 'command', native)
    output = root / 'nonzero'; output.mkdir()
    value = p.observe(spec, artifact, artifact, output)
    assert value['cases'][0]['sourceReturnCode'] == value['cases'][0]['targetReturnCode'] == 3
    assert not value['executionBudgetFailed'] and not value['exitOutsideDeclaredDomain']
    assert not value['mismatches'] and not value['semanticApproval']


def test_project_contract_roundtrip_rederives_recipes_and_rejects_resealed_environment(captured, monkeypatch):
    """Real captures/ELFs; ONLY source ISA metadata and original ingress mocked.

    This checks selection/pinning, not executable RISC-V code or a GMP proof.
    """
    import shutil
    import sys
    from .test_native_captured_deployment import captured_project
    root, _, target_plan = captured
    source_root = root / 'source-fixture'; source_root.mkdir()
    _, source_build, source_plan = captured_project(source_root, language_flags=('-fno-asynchronous-unwind-tables',))
    parse = d.parse
    source_bytes = {path.read_bytes() for path in source_build.iterdir()
                    if path.is_file() and path.read_bytes().startswith(b'\x7fELF')}
    # Confirm no target object/library is accidentally in the mocked boundary.
    assert Path(target_plan['originalObject']['path']).read_bytes() not in source_bytes
    def source_metadata(raw, **kwargs):
        content = raw.raw if isinstance(raw, d.ContentBytes) else raw
        result = parse(raw, **kwargs)
        return dict(result, machine=243) if content in source_bytes else result
    monkeypatch.setattr(d, 'parse', source_metadata)
    record_paths = []
    for role in ('libraryRecords', 'testRecords'):
        record = d.read(source_plan[role]['path'])
        for i, action in enumerate(record['actions']):
            if (action.get('observedOutput') or {}).get('elfHeader'):
                action['observedOutput']['elfHeader']['machine'] = 243
                record['actions'][i] = d.seal({k: v for k, v in action.items() if k != 'actionIdentity'}, 'actionIdentity')
        path = source_root / (role + '.json'); p.write(path, record); record_paths.append(path)
    receipt = root / 'receipt.json'
    source_output = source_plan['originalObjectProducer']['observedOutput']['resolvedPath']
    source_action, = (action for action in d.read(record_paths[0])['actions']
                      if action['kind'] == 'compile'
                      and (action.get('observedOutput') or {}).get('resolvedPath') == source_output)
    context = {'sourceDigest': target_plan['originalObjectProducer']['observedCompileInputs']['sourceDigest'],
               'originalAction': source_action,
               'searchEnvironment': source_plan['originalObjectProducer']['observedCompileInputs']['searchEnvironment']}
    p.write(receipt, {'context': context})
    bundle = root / 'bundle.json'; p.write(bundle, {'nativeInputReceiptPath': str(receipt)})
    run = root / 'run.json'; p.write(run, {})
    run_checks = []
    monkeypatch.setattr(p.route, 'check_run', lambda path: run_checks.append(path) or {'bundle': d.snapshot(bundle)})
    prefix = root / 'guest'; loader = prefix / parse(Path(source_plan['entry']['originalOutput']['path']).read_bytes())['interpreter'].lstrip('/')
    loader.parent.mkdir(parents=True); loader.write_bytes(Path(source_plan['library']['originalOutput']['path']).read_bytes())
    which = shutil.which
    monkeypatch.setattr(shutil, 'which', lambda name, **kw: which('gcc' if name == 'clang' else name, **kw))
    plan = root / 'target-plan.json'; p.write(plan, target_plan)
    output = root / 'project.json'
    value = p.freeze(run, plan, record_paths, output, qemu=sys.executable,
                     runtime_prefix=prefix, cases=p.gmp_cases([42], 1))
    run_checks.clear()
    assert p.check(output) == value
    assert len(run_checks) == 1
    run_checks.clear()
    assert p.check(output) == value
    assert len(run_checks) == 1  # Fresh public checks never reuse a passed validator.
    assert value['profiles']['target']['entryLibraryPositions'] == target_plan['entryLibraryPositions']
    assert not value['semanticApproval']
    value['profiles']['target']['environment']['LC_ALL'] = 'changed'
    p.write(output, d.seal({k: v for k, v in value.items() if k != 'projectEvaluationIdentity'}, 'projectEvaluationIdentity'))
    with pytest.raises(ValueError, match='REDERIVATION_MISMATCH'): p.check(output)


def test_build_output_does_not_follow_a_broken_symlink(toy_project):
    root, _, _, _ = toy_project
    alias = root / 'output-alias'; target = root / 'unexpected-output'
    alias.symlink_to(target)
    with pytest.raises(FileExistsError): p.build_side('fixture', 'target', root / 'unused', alias)
    assert alias.is_symlink() and not target.exists()


def test_request_companion_is_checked_without_rewriting_it(toy_project, monkeypatch):
    root, _, spec, _ = toy_project
    run = d.read(spec['run']['path']); translated = d.read(run['translation']['path'])
    report = root / 'request-report.json'; p.write(report, {'findings': []})
    translated.update(report=d.snapshot(report), attemptArchive={'path': '/fixture/archive.json'})
    translation_path = run['translation']['path']; p.write(translation_path, translated)
    run['translation'] = d.snapshot(translation_path)
    run_path = spec['run']['path']; p.write(run_path, run); spec['run'] = d.snapshot(run_path)
    spec['profiles']['source']['compile']['flags'] += ['-march=rv64gc', '-mabi=lp64d']
    spec['python'] = d.snapshot(__import__('sys').executable)
    specfile = root / 'spec.json'; p.write(specfile, spec)
    monkeypatch.setattr(p.route, 'check_run', lambda path: run)
    request = p.request(specfile, root / 'request-contracts')
    files = p.check_request(request, specfile)
    from riscv2x86_py.l1_process_assessment import POLICY
    assert d.read(request)['runtimeRegistryTemplate']['validators']['L1']['config']['l1Policy']==POLICY
    assert len(files) == 6
    companion = request.parent / 'environment.json'
    companion.write_bytes(companion.read_bytes() + b' ')
    changed = companion.read_bytes()
    with pytest.raises(ValueError, match='REQUEST_REDERIVATION_MISMATCH'):
        p.check_request(request, specfile)
    assert companion.read_bytes() == changed


def test_project_request_admits_checked_original_l2_descriptor_only_for_same_project(toy_project, monkeypatch):
    from riscv2x86_py import native_project_l2 as typed_l2
    from riscv2x86_py import native_original_applicability as applicability
    root, _, spec, _ = toy_project
    run = d.read(spec['run']['path']); translated = d.read(run['translation']['path'])
    report = root / 'request-report.json'; p.write(report, {'findings': []})
    translated.update(report=d.snapshot(report), attemptArchive={'path': '/fixture/archive.json'})
    translation_path = run['translation']['path']; p.write(translation_path, translated)
    run['translation'] = d.snapshot(translation_path)
    run_path = spec['run']['path']; p.write(run_path, run); spec['run'] = d.snapshot(run_path)
    spec['profiles']['source']['compile']['flags'] += ['-march=rv64gc', '-mabi=lp64d']
    spec['python'] = d.snapshot(__import__('sys').executable)
    specfile = root / 'spec.json'; p.write(specfile, spec)
    monkeypatch.setattr(p.route, 'check_run', lambda path: run)
    app = root / 'app.json'; p.write(app, {'project': d.snapshot(specfile)})
    monkeypatch.setattr(applicability, 'check', lambda path: d.read(path))
    l2root = root / 'typed-l2'; l2root.mkdir()
    apiroot = root / 'api'; apiroot.mkdir()
    api_request = apiroot / 'request.json'
    p.write(api_request, {'projectEvaluationIdentity': spec['projectEvaluationIdentity']})
    p.write(apiroot / 'inputs.json', {'spec': d.snapshot(specfile), 'request': d.snapshot(api_request)})
    p.write(l2root / 'inputs.json', {'apiResult': {'path': str(apiroot / 'result.json')},
                                   'applicability': d.snapshot(app)})
    descriptor = typed_l2.planning_descriptor(root / 'out/l2-requirements.json',
        report, '${REPLAY_DIR}/${ATTEMPT_ID}-project-L2-plan.json')
    desc = l2root / 'descriptor.json'; p.write(desc, descriptor)
    # Only upstream L2 checking is fixture-owned; exercise exact request and
    # project binding here. Original provider execution is tested separately.
    monkeypatch.setattr(typed_l2, 'check', lambda path: {'registryDescriptor': d.snapshot(desc)})
    payload = p.request_payload(specfile, root / 'out', app, api_l2_result=l2root / 'result.json')
    assert payload['request.json']['runtimeRegistryTemplate']['validators']['L1']['config']['l1ApiRequest'] == d.snapshot(api_request)
    actual = deepcopy(payload['request.json']['runtimeRegistryTemplate']['validators']['L2'])
    contract = actual['config'].pop('comparisonContract')
    assert actual == descriptor
    assert contract['incomingPolicy'] == payload['request.json']['comparisonPolicy']
    assert contract['level'] == 'L2' and contract['owner'] == 'original-captured-project'
    assert set(payload['request.json']['runtimeRegistryTemplate']['validators']) == {'L0', 'L1', 'L2'}
    p.write(apiroot / 'inputs.json', {'spec': {'digest': 'wrong-project'}})
    with pytest.raises(ValueError, match='L2_SPEC_BINDING_MISMATCH'):
        p.request_payload(specfile, root / 'out', app, api_l2_result=l2root / 'result.json')


def test_selected_observation_replays_original_comparator_and_rejects_changed_context(toy_project, monkeypatch):
    from riscv2x86_py import native_experiment_driver as driver
    root, _, spec, programs = toy_project
    spec['cases'] = p.gmp_cases([42, 43], 10)
    execute = driver.command
    def native(argv, *args):
        return execute(argv[3:] if argv[:2] == ['/usr/bin/env', '-L'] else argv, *args)
    monkeypatch.setattr(driver, 'command', native)
    output = root / 'selected'; output.mkdir()
    result = p.observe(spec, programs['source'], programs['target'], output, case_indices=[1])
    assert result['caseIndices'] == [1] and len(result['cases']) == 1 and not result['mismatches']
    assert not (output / 'case-000000').exists()
    assert p.rederive_observations(spec, programs['source'], programs['target'], output, [1]) == result
    file = output / 'case-000001/source/execution.json'; row = d.read(file)
    row['environment']['GMP_CHECK_RANDOMIZE'] = 'unrelated'; p.write(file, row)
    with pytest.raises(ValueError, match='COMMAND_CONTEXT_MISMATCH'):
        p.rederive_observations(spec, programs['source'], programs['target'], output, [1])
    with pytest.raises(ValueError): p.observation_recipe(spec, programs['source'], programs['target'], [])
