"""Original project L1 binding, compiler witnesses, SMT proof and readback.

The host compiler/capture are real; native frontend ingress is fixture-owned.
These tests do not certify GMP pointer semantics or guest runtime coverage.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import native_original_applicability as app
from riscv2x86_py import native_l1_function_proofs as proofs
from riscv2x86_py import program_machine_inventory as machines
from riscv2x86_py.translation_validation import ValidationLevel, ProgramArtifact
from riscv2x86_py.verification_session import session
from .test_native_captured_deployment import captured
from .test_native_project_evaluation import toy_project
from .test_native_integer_translation import MODEL


@pytest.fixture
def scalar_project(toy_project, monkeypatch):
    root, _, spec, _ = toy_project
    runfile = Path(spec['run']['path']); run = d.read(runfile)
    prepared_path = Path(run['input']['path']); prepared = d.read(prepared_path)
    source = Path(prepared['source']['path'])
    source.write_text('unsigned long value(void){return 0;}\n')
    prepared['source'] = d.snapshot(source); project.write(prepared_path, prepared)
    translation_file = Path(run['translation']['path']); translation = d.read(translation_file)
    manifest_path = Path(translation['candidateManifest']['path']); manifest = d.read(manifest_path)
    manifest['edits'][0]['afterFileDigest'] = d.digest(source); project.write(manifest_path, manifest)
    translation['candidateManifest'] = d.snapshot(manifest_path); project.write(translation_file, translation)
    run.update(input=d.snapshot(prepared_path), translation=d.snapshot(translation_file)); project.write(runfile, run)
    spec['run'] = d.snapshot(runfile)
    specfile = root / 'scalar-project.json'; project.write(specfile, spec)
    ast = {'kind': 'TranslationUnitDecl', 'inner': [{
        'kind': 'FunctionDecl', 'id': 'compiler-value', 'name': 'value', 'mangledName': 'value',
        'type': {'qualType': 'unsigned long (void)'}, 'inner': [{'kind': 'CompoundStmt', 'inner': []}]}]}
    records = [{'functionAstPath': [0], 'instanceBindingIdentity': 'instance'}]
    monkeypatch.setattr(app, 'context', lambda path: (spec, ast, records, source.read_bytes(), MODEL))
    folder = root / 'fresh'; folder.mkdir()
    builds = {side: project.build_side(specfile, side, source, folder / side) for side in ('source', 'target')}
    inventory_path = root / 'machines.json'; machines.acquire(specfile, builds, inventory_path)
    return root, specfile, spec, builds, inventory_path, ast, records


def test_original_receipts_and_compiler_witnesses_produce_a_real_function_theorem(scalar_project):
    root, specfile, _, _, inventory_path, _, _ = scalar_project
    ref = proofs.acquire(specfile, d.snapshot(inventory_path), root / 'proofs.json')
    value = proofs.check(ref['path'])
    assert value['allEditedFunctionOwnersAccounted'] and value['allEditedFunctionsProved']
    assert value['statusCounts'] == {'verified': 1}
    assert value['compilerWitnessArtifacts']
    assert value['functions'][0]['proof']['allInputBitPatternsChecked']
    assert not value['programEquivalenceProved'] and not value['semanticApproval']


def test_unsupported_owner_does_not_stop_supported_owner(scalar_project):
    root, specfile, _, builds, inventory_path, ast, records = scalar_project
    ast['inner'].append({'kind': 'FunctionDecl', 'id': 'compiler-pointer', 'name': 'pointer',
        'mangledName': 'pointer', 'type': {'qualType': 'unsigned long (unsigned long *)'},
        'inner': [{'kind': 'ParmVarDecl', 'type': {'qualType': 'unsigned long *'}}, {'kind': 'CompoundStmt'}]})
    records.append({'functionAstPath': [1], 'instanceBindingIdentity': 'pointer-instance'})
    machines.acquire(specfile, builds, root / 'mixed-machines.json')
    ref = proofs.acquire(specfile, d.snapshot(root / 'mixed-machines.json'), root / 'mixed.json')
    value = proofs.check(ref['path'])
    assert value['statusCounts'] == {'inconclusive': 1, 'verified': 1}
    assert value['allEditedFunctionOwnersAccounted'] and not value['allEditedFunctionsProved']


def test_internal_static_function_selection_is_separate_from_external_harness_admission(scalar_project):
    from riscv2x86_py import native_original_api as api
    from .test_native_integer_translation import MODEL
    _, _, _, _, _, ast, records = scalar_project
    ast['inner'][0]['storageClass'] = 'static'
    with pytest.raises(ValueError, match='EXPORTED_DEFINITION_REQUIRED'):
        api.selection(ast, records, b'fixture', MODEL, [0])
    selected = api.selection(ast, records, b'fixture', MODEL, [0], allow_internal=True)
    assert selected['interface']['return']['bits'] == 64
    with pytest.raises(ValueError, match='SELECTION_MODE_INVALID'):
        api.selection(ast, records, b'fixture', MODEL, [0], allow_internal='true')


def test_compiler_witness_rejects_ast_signature_that_does_not_match_the_actual_input(scalar_project):
    root, specfile, _, builds, _, ast, _ = scalar_project
    ast['inner'][0]['type']['qualType'] = 'unsigned long (unsigned long)'
    ast['inner'][0]['inner'].insert(0, {'kind': 'ParmVarDecl', 'type': {'qualType': 'unsigned long'}})
    machines.acquire(specfile, builds, root / 'wrong-signature-machines.json')
    ref = proofs.acquire(specfile, d.snapshot(root / 'wrong-signature-machines.json'), root / 'wrong.json')
    value = proofs.check(ref['path'])
    assert value['statusCounts'] == {'inconclusive': 1}
    assert value['functions'][0]['reasonCodes'] == ['L1_COMPILER_INTERFACE_WITNESS_UNAVAILABLE']


def test_resealed_forged_proof_is_not_authority(scalar_project):
    root, specfile, _, _, inventory_path, _, _ = scalar_project
    ref = proofs.acquire(specfile, d.snapshot(inventory_path), root / 'proofs.json')
    value = d.read(ref['path']); value['functions'][0]['proof']['allInputBitPatternsChecked'] = False
    value = d.seal({k: v for k, v in value.items() if k != 'functionProofsIdentity'}, 'functionProofsIdentity')
    project.write(Path(ref['path']), value)
    with pytest.raises(ValueError, match='REDERIVATION_MISMATCH'): proofs.check(ref['path'])


def test_same_named_linked_symbol_is_not_an_object_origin_proof(scalar_project):
    import shutil
    import subprocess
    from riscv2x86_py.l1_machine_relation import Unsupported
    root, _, _, builds, _, _, _ = scalar_project
    source = root / 'other.c'; source.write_text('unsigned long value(void){return 1;}\n')
    library = root / 'other.so'
    subprocess.run([shutil.which('gcc'), '-O2', '-shared', '-fPIC', str(source), '-o', str(library)],
                   check=True, capture_output=True)
    facts = machines._derive_declared_region(library.read_bytes(), 'value')
    with pytest.raises(Unsupported, match='CODE_CORRESPONDENCE_REQUIRED'):
        proofs.object_origin(builds['source']['object'], facts)


def test_missing_solver_is_accounted_without_stopping_execution_evidence(scalar_project, monkeypatch):
    root, specfile, _, _, inventory_path, _, _ = scalar_project
    def unavailable(): raise ImportError('solver intentionally unavailable at dependency boundary')
    monkeypatch.setattr(proofs, '_backend_identity', unavailable)
    ref = proofs.acquire(specfile, d.snapshot(inventory_path), root / 'unavailable.json')
    value = proofs.check(ref['path'])
    assert value['backend']['available'] is False
    assert value['statusCounts'] == {'inconclusive': 1}
    assert value['allEditedFunctionOwnersAccounted']
    assert not value['allEditedFunctionsProved']
    assert not value['compilerWitnessArtifacts']


def test_cached_and_uncached_recheck_and_witness_mutation(scalar_project):
    root, specfile, _, _, inventory_path, _, _ = scalar_project
    ref = proofs.acquire(specfile, d.snapshot(inventory_path), root / 'proofs.json')
    with session(): cached = proofs.check(ref['path'])
    with session(0): uncached = proofs.check(ref['path'])
    assert cached == uncached
    path = Path(cached['compilerWitnessArtifacts'][0]['path'])
    path.write_bytes(path.read_bytes() + b' ')
    with session(), pytest.raises(ValueError): proofs.check(ref['path'])


def test_original_l1_automatically_consumes_function_theorem_without_scope_escalation(scalar_project, monkeypatch):
    root, specfile, _, builds, _, _, _ = scalar_project
    from riscv2x86_py import native_experiment_driver as driver
    execute = driver.command
    monkeypatch.setattr(driver, 'command', lambda argv, *args:
        execute(argv[3:] if argv[:2] == ['/usr/bin/env', '-L'] else argv, *args))
    monkeypatch.setattr(app, 'check', lambda path: {'project': d.snapshot(specfile), 'facts': {}})
    programs = {side: ProgramArtifact(side, build['program']['path'], 'executable', build['program']['digest'])
                for side, build in builds.items()}
    layer = project.factory({'specPath': str(specfile), 'level': 'L1', 'applicabilityPath': 'fixture',
                             'workDirectory': str(root / 'l1')})(
        level=ValidationLevel.L1, source_program_artifact=programs['source'], target_program_artifact=programs['target'])
    detail = json.loads(layer.detail)
    checked = detail['obligationAssessment']['claimConsumption']['functionRefinement']
    assert checked['statusCounts'] == {'verified': 1}
    assert detail['projectEvidence']['l1FunctionProofs']
    assert layer.status.value == 'inconclusive'  # function theorem != whole project proof
    assert not detail['obligationAssessment']['programRequirementsComplete']
