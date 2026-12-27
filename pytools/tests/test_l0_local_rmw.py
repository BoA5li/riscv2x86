"""Check the independent reference binding without relying on a particular corpus."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace as NS
import shutil
import sys

import pytest

from riscv2x86_py import automatic_build_command as build, automatic_validation as validation
from riscv2x86_py import l0_local_rmw as profile, l0_manifest_builder as builder
from riscv2x86_py import l0_build_matrix as matrix


def request():
    config = dict(schemaVersion=validation.AUTO_L0_SCHEMA, linkKind='executable',
                  sourcePath='a.c', targetPath='b.c', workDirectory='work', timeoutSeconds=30,
                  sourceDigest='sha256:'+'a'*64, targetDigest='sha256:'+'b'*64)
    req = dict(sourceBuild=dict(artifactKind='object'), targetBuild=dict(
        artifactKind='executable', command=['driver']),
        runtimeRegistryTemplate={'validators': {'L0': {'config': config}}})
    profile.configure(req)
    return req, config


@pytest.mark.parametrize('change', [{}, {'linkKind':'shared_library'}, {'buildProfile':'other'},
                                    {'schemaVersion':validation.AUTO_L0_SCHEMA}, {'extra':True}])
def test_closed_profile(change):
    req, config = request()
    assert req['targetBuild']['command'] == ['driver','--local-rmw-o2']
    assert '-O2' in req['sourceBuild']['command']
    if change:
        with pytest.raises(ValueError):
            validation.build_auto_l0_validator({**config, **change})
    else:
        assert callable(validation.build_auto_l0_validator(config))


@pytest.mark.parametrize('optimized', [False, True])
def test_canonical_binding(tmp_path, monkeypatch, optimized):
    # Real GCC for the evaluation executable and both competing reference cells.
    # Stand in for missing toolchains in the remaining matrix cells.
    if not shutil.which('gcc'):
        pytest.skip('requires GCC')
    deps = NS(headers=(), include_directories=(), library_directories=(), libraries=(), library_paths=())
    monkeypatch.setattr(build, 'dependencies_from_translated_report', lambda *a,**k:deps)
    monkeypatch.setattr(builder, 'resolve_runtime_contracts', lambda *a:deps)
    monkeypatch.setattr(builder, 'validate_runtime_contract_version', lambda *a:None)
    source = tmp_path/'a.c'
    source.write_text('int f(int x){return x*3;} int main(void){return f(1);}')
    target = tmp_path/'actual'
    monkeypatch.setattr(sys,'argv',['test','--target',str(source),'--output',str(target),
                                    '--kind','executable']+(['--local-rmw-o2'] if optimized else []))
    assert build.main() == 0
    translation = NS(identity='sha256:'+'1'*64, translation_plan_id='plan', proof_identity='proof',
                     runtime_contract_id='runtime',runtime_contract_version='1',recipe_id='recipe')
    original = builder._checked
    def checked(argv, cwd, timeout, *, cell, stage):
        if cell in ('gcc-O0-none','gcc-O2-none'):
            return original(argv,cwd,timeout,cell=cell,stage=stage)
        if '-o' in argv:
            if cell == 'source-rv64' and optimized:
                assert list(argv[:argv.index('-c')]) == request()[0]['sourceBuild']['command'][:-4]
            Path(argv[argv.index('-o')+1]).write_text(cell)
        return 'test-triple'
    monkeypatch.setattr(builder,'_checked',checked)
    monkeypatch.setattr(builder,'_elf',lambda *a:builder.ExpectedElf(
        'ELF64','little','REL','test','SYSV','0','0','',(),(),'',(),()))
    m, src, dst = builder.build_l0_reference_manifest(
        source_path=source,target_path=source,output_directory=tmp_path/'ref',translation=translation,
        link_kind='executable',**(profile.reference_options() if optimized else {}))
    manifest = matrix._load_manifest(m)
    assert len(manifest.targets) == 18
    assert m.canonical_cell == ('gcc-O2-none' if optimized else 'gcc-O0-none')
    assert target.read_bytes() == Path(dst.artifact_path).read_bytes()
    assert not matrix._check_manifest_binding(manifest,m,translation,src,dst)
    wrong = replace(m,canonical_optimization='-O0' if optimized else '-O2')
    assert matrix._check_manifest_binding(manifest,wrong,translation,src,dst)
    assert matrix._check_manifest_binding(manifest,m,translation,replace(src,artifact_digest='bad'),dst)


@pytest.mark.parametrize('bad_side', [None,'source','target'])
def test_runner_uses_declared_profile_and_rejects_mismatches(tmp_path, monkeypatch, bad_side):
    from hashlib import sha256
    _, config = request()
    for side in ('source', 'target'):
        path = tmp_path/(side+'.c')
        path.write_text('int main(void){return 0;}')
        config[side+'Path'] = str(path)
        config[side+'Digest'] = 'sha256:'+sha256(path.read_bytes()).hexdigest()
    def reference(**kwargs):
        for key, value in profile.reference_options().items():
            assert kwargs[key] == value
        return object(), NS(artifact_digest='source'), NS(artifact_digest='target')
    monkeypatch.setattr(validation, 'build_l0_reference_manifest', reference)
    marker = object()
    monkeypatch.setattr(validation, 'run_l0_build_matrix', lambda *a,**kw:marker)
    result = validation.build_auto_l0_validator(config)(
        level=validation.ValidationLevel.L0, translation_artifact=object(),
        source_program_artifact=NS(artifact_digest='bad' if bad_side=='source' else 'source'),
        target_program_artifact=NS(artifact_digest='bad' if bad_side=='target' else 'target'))
    if bad_side:
        assert result.status is validation.ValidationStatus.FAILED and bad_side in result.detail
    else:
        assert result is marker
