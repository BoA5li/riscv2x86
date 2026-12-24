"""Negative build tests use the same compiler entry point as automatic evaluation."""
import json
import shutil
import sys
import subprocess
from pathlib import Path

import pytest

from riscv2x86_py import automatic_build_command as build
from riscv2x86_py.runtime_dependency_binding import preflight_runtime_contracts
from riscv2x86_py.runtime_build_manifest import SOURCES, write_manifest


TIME = 'rv2x86.controlled-time.checked.v1@v1'


def test_runtime_preflight(tmp_path):
    assert not preflight_runtime_contracts(tmp_path, []).library_paths
    with pytest.raises(ValueError, match='runtime.build-manifest-missing'):
        preflight_runtime_contracts(tmp_path, [TIME])
    manifest = tmp_path / 'build/riscv2x86-runtime-build.json'
    manifest.parent.mkdir()
    for invalid in ('{', '[]', '{}'):
        manifest.write_text(invalid)
        with pytest.raises(ValueError, match='RUNTIME_BUILD_MANIFEST_INVALID'):
            preflight_runtime_contracts(tmp_path, [TIME])


def test_shipped_runtime_link_and_stale_archive(tmp_path):
    gcc = shutil.which('gcc')
    if not gcc or not shutil.which('ar'):
        pytest.skip('native GCC/ar required')
    manifest = tmp_path / 'build/riscv2x86-runtime-build.json'
    manifest.parent.mkdir()
    objects = []
    for name in SOURCES:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(__file__).resolve().parents[2] / name, path)
    for source in (tmp_path / 'runtime').glob('*.c'):
        obj = source.with_suffix('.o')
        subprocess.run([gcc, '-fPIC', '-fno-lto', '-I', tmp_path / 'runtime/include',
                        '-c', source, '-o', obj], check=True)
        objects.append(obj)
    archive = manifest.parent / 'libriscv2x86_runtime.a'
    subprocess.run(['ar', 'rcs', archive, *objects], check=True)
    write_manifest(tmp_path, archive, gcc, 'GNU', manifest, '-fPIC -fno-lto')
    deps = preflight_runtime_contracts(tmp_path, [TIME])
    assert deps.library_paths == (str(archive),)
    subprocess.run([gcc, '-shared', '-Wl,-z,defs', '-fPIC', '-I', deps.include_directories[0],
                    '-x', 'c', '-', '-x', 'none', *deps.library_paths, '-o', tmp_path / 'probe.so'],
                   input='#include "riscv2x86_csr_runtime.h"\n'
                         'uint64_t probe(void){return rv2x86_read_time_trace_checked_v1(0,0);}',
                   text=True, check=True)
    archive.write_bytes(b'changed')
    with pytest.raises(ValueError, match='ARCHIVE_IDENTITY_MISMATCH'):
        preflight_runtime_contracts(tmp_path, [TIME])
    archive.unlink()
    with pytest.raises(ValueError, match='runtime.archive-missing'):
        preflight_runtime_contracts(tmp_path, [TIME])


@pytest.mark.parametrize('source,stage', [('invalid syntax', 'compile'), ('int x;', 'link'),
                                           ('int main(void){return 0;}', None)])
def test_target_build_diagnostics(tmp_path, monkeypatch, capsys, source, stage):
    if not shutil.which('gcc'):
        pytest.skip('native GCC required')
    target = tmp_path / 'target.c'
    target.write_text(source)
    report = tmp_path / 'translated_report.json'
    report.write_text('{"findings":[]}')
    monkeypatch.setattr(sys, 'argv', ['build', '--target', str(target), '--kind', 'executable',
                                     '--output', str(tmp_path / 'program'),
                                     '--translated-report', str(report)])
    rc = build.main()
    err = capsys.readouterr().err
    if stage:
        assert rc and json.loads(err.splitlines()[-1])['reasonCode'] == f'evaluation.target-{stage}-failed'
    else:
        assert rc == 0 and not err


def test_dependency_failure_precedes_compilation(tmp_path, monkeypatch, capsys):
    report = tmp_path / 'translated_report.json'
    report.write_text(json.dumps({'findings': [{'translationOutcome': 'emitted',
                      'approvalArtifact': {'artifactVersion': 'phase6-csr-runtime-v1'}}]}))
    monkeypatch.setattr(sys, 'argv', ['build', '--target', 'unreachable.c', '--kind', 'shared_library',
                                     '--repository-root', str(tmp_path), '--output', str(tmp_path / 'a.so'),
                                     '--translated-report', str(report)])
    assert build.main() == 2
    diagnostic = json.loads(capsys.readouterr().err)
    assert diagnostic['reasonCode'] == 'runtime.dependency-resolution-failed'
    assert 'runtime.build-manifest-missing' in diagnostic['detail']
