"""Fresh-byte performance reuse, original ingress, and non-authoritative exports.

Actual host GNU tools exercise parsing and linked ELF fixtures. These tests
are not a GMP/RV64 semantic or complete-program proof.
"""
import base64
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_elf_runtime as elf
from riscv2x86_py import native_original_evaluation as bridge
from riscv2x86_py import native_program_proof_inputs as inputs
from riscv2x86_py.verification_session import session
from .test_native_elf_runtime import elves
from .test_native_captured_deployment import captured


def test_one_read_binds_identity_and_parsed_content(tmp_path):
    path = tmp_path / 'body'; path.write_bytes(b'original')
    with session() as active:
        ref, content = d.snapshot_content(path)
        assert ref == {'path': str(path), 'resolvedPath': str(path),
                       'digest': 'sha256:' + hashlib.sha256(content.raw).hexdigest()}
        assert content.raw == b'original'
        assert active.profile()['fileReads']['totals']['reads'] == 1


def test_exact_duplicate_snapshots_are_grouped_only_within_one_call(tmp_path):
    path = tmp_path / 'body'; path.write_bytes(b'first')
    ref = d.snapshot(path)
    with session() as active:
        d.verify_snapshots([ref, dict(ref), ref])
        assert active.profile()['fileReads']['totals']['reads'] == 1
        d.verify_snapshots([ref, ref])
        assert active.profile()['fileReads']['totals']['reads'] == 2
        before = path.stat(); path.write_bytes(b'other')
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with pytest.raises(ValueError, match='DEPLOYMENT_INPUT_CHANGED'):
            d.verify_snapshots([ref])
        assert active.profile()['fileReads']['totals']['reads'] == 3


def test_duplicate_aliases_and_conflicting_expectations_never_disappear(tmp_path):
    target = tmp_path / 'body'; target.write_bytes(b'first')
    alias = tmp_path / 'alias'; alias.symlink_to(target)
    refs = [d.snapshot(target), d.snapshot(alias)]
    with session() as active:
        d.verify_snapshots(refs)
        assert active.profile()['fileReads']['totals']['reads'] == 2
        wrong = dict(refs[0], digest='sha256:' + '0' * 64)
        with pytest.raises(ValueError, match='REFERENCE_CONFLICT'):
            d.verify_snapshots([refs[0], wrong])
        alias.unlink(); other = tmp_path / 'other'; other.write_bytes(b'first')
        alias.symlink_to(other)
        with pytest.raises(ValueError, match='DEPLOYMENT_INPUT_CHANGED'):
            d.verify_snapshots(refs)


def test_retarget_during_content_read_rejects(tmp_path, monkeypatch):
    first = tmp_path / 'first'; second = tmp_path / 'second'
    first.write_bytes(b'same'); second.write_bytes(b'same')
    alias = tmp_path / 'alias'; alias.symlink_to(first)
    read = d.read_content
    def retarget(path):
        raw = read(path)
        alias.unlink(); alias.symlink_to(second)
        return raw
    monkeypatch.setattr(d, 'read_content', retarget)
    with pytest.raises(ValueError, match='RESOLUTION_CHANGED'):
        d.snapshot_content(alias)


def test_elf_reuse_is_content_bound_immutable_and_approval_free(elves):
    root, _ = elves; path = root / 'libapi.so'; raw = path.read_bytes()
    with session() as active:
        first = elf.parse(raw, readonly=True)
        assert elf.parse(raw, readonly=True) is first
        with pytest.raises(TypeError): first['needed'].append('injected')
        owned = elf.parse(raw); owned['needed'].append('caller-owned')
        assert 'caller-owned' not in elf.parse(raw)['needed']
        assert not first['abiContractVerified'] and not first['relocationSemanticsVerified']
        bad = bytearray(raw); bad[4] = 1
        with pytest.raises(ValueError): elf.parse(bytes(bad), readonly=True)
        assert active.profile()['memoization']['native-elf-runtime-metadata.v1']['hits'] >= 2
    with session(0) as active:
        assert elf.parse(raw) == dict(first)
        assert active.profile()['memoization']['native-elf-runtime-metadata.v1']['budgetSkips'] == 1


def test_link_recipe_and_duplicate_argument_positions_are_preserved(captured):
    _, _, plan = captured
    action = plan['entry']['action']
    with session() as active:
        first = d.captured_link(action); second = d.captured_link(action)
        assert first == second == plan['entry']
        assert [r['argumentIndex'] for r in first['inputs']] == [r['argumentIndex'] for r in plan['entry']['inputs']]
        assert first['action']['arguments'] == action['arguments']
        assert active.profile()['memoization']['native-elf-runtime-metadata.v1']['hits'] > 0
        # An already parsed file must still be read from its current bytes.
        ref = first['inputs'][0]; path = Path(ref['path']); original = path.read_bytes()
        bad = bytearray(original); bad[4] = 1; before = path.stat()
        path.write_bytes(bad); os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        with pytest.raises(ValueError): d.captured_link(action)


def test_original_inspection_shares_one_fresh_ingress_without_an_approval_cache(tmp_path, monkeypatch):
    calls = []
    run = {'originalRunIdentity': 'run', 'translation': {'path': '/translation'}}
    def check_run(path): calls.append(('run', path)); return deepcopy(run)
    def contracts(path): calls.append(('contracts', path)); return {}, SimpleNamespace(required_levels=())
    monkeypatch.setattr(bridge.route, 'check_run', check_run)
    monkeypatch.setattr(bridge, 'contracts', contracts)
    monkeypatch.setattr(bridge.route, 'bound_evaluation_request', lambda *a:
                        {'validationUnit': 'program', 'runtimeRegistryTemplate': {'validators': {}}})
    first, actual, refs = bridge._inspection_context('/run', '/request')
    assert actual == run and refs == {} and not first['semanticApproval']
    assert calls == [('run', '/run'), ('contracts', '/request')]
    assert bridge.inspect('/run', '/request') == first
    assert len(calls) == 4  # another public call starts again from live inputs


def export_fixture(tmp_path):
    root = tmp_path / 'source'; root.mkdir()
    def write(name, value):
        path = root / name; path.write_text(json.dumps(value)); return d.snapshot(path)
    def raw(name, value):
        path = root / name; path.write_bytes(value); return d.snapshot(path)
    project = write('project.json', {'schemaVersion': 'riscv2x86.original-project-evaluation.v1',
        'projectEvaluationIdentity': 'project', 'profiles': {s: {'entry': {'inputs': []},
        'library': {'inputs': []}} for s in ('source', 'target')}})
    translation = write('translation.json', {'report': write('report.json', {'findings': []})})
    run = write('run.json', {'translation': translation})
    programs = {}
    for side in ('source', 'target'):
        program = raw(side, b'analysis bytes, NOT an executable proof')
        artifact = {'artifact_path': program['path'], 'artifact_digest': program['digest']}
        programs[side + 'ProgramArtifact'] = artifact
        folder = root / (side + '.project'); folder.mkdir()
        write(side + '.project/result.json', {
            'schemaVersion': 'riscv2x86.original-project-build.v1', 'side': side,
            'projectEvaluationIdentity': 'project', 'program': program,
            'input': raw(side + '.i', b'void function(void){}'),
            'object': raw(side + '.o', b'object bytes'),
            'library': raw(side + '.so', b'library bytes')})
    result = write('evaluation-result.json', {
        'schemaVersion': 'riscv2x86.evaluation-result.v2', **programs})
    bridge_ref = write('evaluation.json', {
        'schemaVersion': 'riscv2x86.native-original-evaluation.v1',
        'inputs': {'run': run}, 'evaluationResult': result})
    refs = write('inputs.json', {
        'schemaVersion': 'riscv2x86.original-api-assessment-input.v1',
        'project': project, 'run': run})
    assessment = write('assessment.json', {
        'schemaVersion': 'riscv2x86.original-api-assessment.v1',
        'inputs': refs, 'evaluation': bridge_ref})
    return root / 'assessment.json'


def test_retained_bytes_export_round_trips_without_accepting_a_historical_verifier(tmp_path, monkeypatch):
    assessment = export_fixture(tmp_path)
    # This route deliberately never executes a current/old semantic checker.
    monkeypatch.setattr(bridge, 'check', lambda *a: pytest.fail('collector invoked validator'))
    monkeypatch.setattr(inputs, 'CHUNK', 7)
    out = tmp_path / 'export'
    manifest = inputs.collect(assessment, out)
    assert not manifest['programProofProduced']
    assert not manifest['historicalVerifierAcceptedAsCurrent']
    assert not manifest['semanticApproval']
    assert manifest == json.loads((out / 'manifest.json').read_text())
    for row in manifest['files']:
        raw = b''.join(base64.decodebytes((out / part).read_bytes()) for part in row['parts'])
        assert len(raw) == row['bytes']
        assert 'sha256:' + hashlib.sha256(raw).hexdigest() == row['digest']
    with pytest.raises(FileExistsError): inputs.collect(assessment, out)


def test_export_rejects_changed_references_and_budget_overflow(tmp_path):
    assessment = export_fixture(tmp_path)
    with pytest.raises(ValueError, match='BYTE_BUDGET'):
        inputs.collect(assessment, tmp_path / 'too-small', max_bytes=1)
    value = json.loads(assessment.read_text()); ref = value['inputs']
    Path(ref['path']).write_text('{}')
    with pytest.raises(ValueError, match='REFERENCE_CHANGED'):
        inputs.collect(assessment, tmp_path / 'changed')


def test_archive_cache_preserves_member_bytes_and_public_ownership(elves):
    import shutil
    import subprocess
    from riscv2x86_py.native_dependency_evidence import archive_members
    root, cc = elves
    ar = shutil.which('ar')
    if not ar: pytest.skip('GNU ar required')
    subprocess.run([cc, '-fPIC', '-c', str(root / 'api.c'), '-o', str(root / 'api.o')], check=True)
    subprocess.run([ar, 'rcs', str(root / 'libarchive.a'), str(root / 'api.o')], check=True)
    raw = (root / 'libarchive.a').read_bytes()
    with session() as active:
        frozen = archive_members(raw, readonly=True)
        assert archive_members(raw, readonly=True) is frozen
        assert any(row['bytes'] == (root / 'api.o').read_bytes() for row in frozen)
        owned = archive_members(raw); owned.clear()
        assert archive_members(raw)
        with pytest.raises(ValueError): archive_members(b'changed archive', readonly=True)
        assert active.profile()['memoization']['native-archive-members.v1']['hits'] >= 2
