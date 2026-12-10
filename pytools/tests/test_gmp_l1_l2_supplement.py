import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from riscv2x86_py import native_captured_deployment as d

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'experiment'))
import verify_gmp_l1_l2_supplement as supplement


@pytest.mark.parametrize('script', ['verify_gmp_l0_supplement', 'verify_gmp_l1_l2_supplement'])
def test_cli_uses_verifier_worktree_even_when_experiment_helpers_add_their_own_path(tmp_path, script):
    repo = Path(__file__).resolve().parents[2]
    verifier = tmp_path / 'verifier' / 'pytools'
    shutil.copytree(repo / 'pytools/riscv2x86_py', verifier / 'riscv2x86_py',
                    ignore=shutil.ignore_patterns('__pycache__'))
    command = (
        'import importlib, sys; from pathlib import Path; '
        'sys.path.insert(0, sys.argv[1]); importlib.import_module(sys.argv[2]); '
        'from riscv2x86_py import ghidra_preflight; '
        'assert Path(ghidra_preflight.__file__).resolve().parents[1] == Path(sys.argv[3])'
    )
    subprocess.run([sys.executable, '-c', command, str(repo / 'experiment'), script, str(verifier)],
                   cwd=tmp_path, env={**os.environ, 'PYTHONPATH': str(verifier)}, check=True)


def test_loader_matches_only_the_staged_path(tmp_path):
    library = tmp_path / 'libgmp.so.10'
    library.touch()
    ref = d.snapshot(library)
    line = f'\tlibgmp.so.10 => {library} (0x00007fac)\n'
    assert supplement.loader_matches(line, library.name, ref)
    assert not supplement.loader_matches(line.replace(str(tmp_path), '/usr/lib'), library.name, ref)
    assert not supplement.loader_matches(line + line, library.name, ref)


def test_clang_artifacts_bind_to_the_candidate(tmp_path):
    refs = {}
    for name in ('candidate.i', 'candidate.o', 'candidate.so'):
        p = tmp_path / name
        p.write_text(name)
        refs[name] = d.snapshot(p)
    raw, obj, lib = [refs[name] for name in ('candidate.i', 'candidate.o', 'candidate.so')]

    def step(*args):
        return {'returncode': 0, 'timed_out': False, 'arguments': list(args)}

    evidence = {
        'status': 'verified', 'profile': 'clang-O0-none-baseline-warnings',
        'inputReferences': [raw],
        'steps': {'candidateCompile': step('clang', '-O0', raw['path'], '-o', obj['path']),
                  'candidateLink': step('clang', obj['path'], '-o', lib['path']),
                  'load': step('load', lib['path'])},
        'elf': {'object': {'file': obj}, 'shared_library': {'file': lib}},
    }
    layer = {'detail': json.dumps({'translationIdentity': 't', 'targetInput': raw})}
    assert supplement.target_build(evidence, layer, tmp_path, raw, 't')['library'] == lib
    with pytest.raises(ValueError, match='input or build steps'):
        supplement.target_build(evidence, layer, tmp_path, raw, 'different-translation')
    Path(lib['path']).write_text('tampered')
    with pytest.raises(ValueError, match='DEPLOYMENT_INPUT_CHANGED'):
        supplement.target_build(evidence, layer, tmp_path, raw, 't')


def test_relink_loads_and_executes_supplemental_library(tmp_path):
    cc = shutil.which('gcc')
    if cc is None:
        pytest.skip('host GCC is required')
    orig, supplement_obj, entry_obj = [tmp_path / f'{name}.o' for name in ('original', 'supplement', 'entry')]
    soname = 'libsample.so.1'
    original_lib, new_lib = tmp_path / soname, tmp_path / 'supplement.so'
    for path, text in [(orig, 'int value(void){return 0;}'),
                       (supplement_obj, 'int value(void){return 7;}'),
                       (entry_obj, 'int value(void); int main(void){return value();}')]:
        subprocess.run([cc, '-x', 'c', '-fPIC', '-c', '-o', str(path), '-'], input=text,
                       text=True, check=True)
    for path, obj in [(original_lib, orig), (new_lib, supplement_obj)]:
        subprocess.run([cc, '-shared', '-Wl,-soname,' + soname, str(obj), '-o', str(path)], check=True)
    original_entry = tmp_path / 'original-entry'
    args = [cc, str(entry_obj), str(original_lib), '-Wl,-rpath', '-Wl,' + str(tmp_path), '-o', str(original_entry)]
    subprocess.run(args, check=True)
    interpreter = d.parse(original_entry.read_bytes())['interpreter']
    work = tmp_path / 'case'
    work.mkdir()
    spec = {'profiles': {'target': {
        'machine': 62, 'object': d.snapshot(orig), 'library': {'originalOutput': d.snapshot(original_lib)},
        'entry': {'action': {'arguments': args}, 'compiler': d.snapshot(cc), 'outputIndex': 6,
                  'inputs': [{'argumentIndex': 1}, {'argumentIndex': 2}], 'directory': str(tmp_path),
                  'searchPathArguments': [{'argumentIndex': 4, 'directories': [str(tmp_path)]}]},
        'environment': {'PATH': '/usr/bin:/bin'}, 'entryLibraryPositions': [2]}},
        'targetLoader': d.snapshot(interpreter), 'timeoutSeconds': 30}
    program, proof = supplement.deploy(spec, {'library': d.snapshot(original_lib)},
                                       {'object': d.snapshot(supplement_obj), 'library': d.snapshot(new_lib)}, work)
    assert program is not None, proof
    log = subprocess.run([interpreter, '--list', program.artifact_path],
                         text=True, capture_output=True, check=True).stdout
    assert supplement.loader_matches(log, soname, proof['library'])
    assert subprocess.run([program.artifact_path]).returncode == 7
