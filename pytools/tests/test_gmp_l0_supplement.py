from pathlib import Path
from types import SimpleNamespace

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.l0_artifact_manifest import ExpectedElf
from riscv2x86_py.l0_build_matrix import CommandResult

import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'experiment'))
import verify_gmp_l0_supplement as supplement


@pytest.mark.parametrize(('fault', 'status'), [
    (None, 'verified'), ('extra-warning', 'failed'), ('loader-failure', 'failed'),
    ('changed-baseline', 'inconclusive'),
])
def test_clang_supplement_uses_only_corroborated_warnings_and_actual_load(tmp_path, monkeypatch, fault, status):
    source, target = (tmp_path / name for name in ('source.i', 'target.i'))
    for path in (source, target):
        path.write_text('int example;')
    clang = str(tmp_path / 'clang')
    Path(clang).touch()
    flag = '-Wunused-value'
    error = f'example.c:10:2: error: expression result unused [-Werror,{flag}]'
    warning = f'example.c:10:2: warning: expression result unused [{flag}]'
    detail = {
        'cell': 'clang-O0-none', 'stage': 'compile', 'translationIdentity': 'fake',
        'sourceInput': d.snapshot(source), 'targetInput': d.snapshot(target),
        'arguments': ['clang', '-c', '-x', 'cpp-output', '-O0', '-fPIC', '-Werror',
                      str(target), '-o', 'unused.o'],
        'baselineWarningProbe': {'status': 'all_reported_errors_reproduced',
                                 'unmatched': [], 'matched': [error]},
    }
    spec = {'profiles': {'target': {'compile': {'flags': ['-x', 'cpp-output']},
                                    'environment': {'PATH': str(tmp_path)},
                                    'library': {'inputs': []}, 'object': {'argumentIndex': 2}}},
            'timeoutSeconds': 10}
    monkeypatch.setattr(supplement.shutil, 'which', lambda *_a, **_k: clang)
    monkeypatch.setattr(supplement, 'translation_artifact_from_dict',
                        lambda _: SimpleNamespace(identity='fake', runtime_contract_id='riscv2x86.runtime.none'))
    monkeypatch.setattr(d, '_argv', lambda *_: ('gcc', '-shared', '{object}', '-o', '{output}'))

    def run(argv, cwd, timeout):
        if '-dumpmachine' in argv:
            return CommandResult(0, stdout='x86_64-linux-gnu')
        if argv[0] != clang:
            return CommandResult(111 if fault == 'loader-failure' else 0)
        if '-fsyntax-only' in argv:
            assert '-Werror' in argv and '-Wno-error=unused-value' in argv
            return CommandResult(0, stderr='' if fault == 'changed-baseline' else warning)
        Path(argv[argv.index('-o') + 1]).touch()
        if '-c' in argv:
            assert '-Werror' in argv and '-Wno-error=unused-value' in argv
            return CommandResult(0, stderr=warning + ('\n' + warning.replace(':10:', ':11:')
                                                    if fault == 'extra-warning' else ''))
        return CommandResult(0)

    def inspect(path, *_):
        return ExpectedElf('ELF64', 'little', 'REL' if path.suffix == '.o' else 'DYN',
                           'Advanced Micro Devices X86-64', 'UNIX - System V',
                           '0', '0x0', '', (), (), '', (), ()), ''

    monkeypatch.setattr(supplement, '_run', run)
    monkeypatch.setattr(supplement, '_inspect_elf', inspect)
    report = supplement.run_clang(detail, supplement.baseline_scope(detail), spec,
                                  {'translationArtifact': {}}, tmp_path / 'out')
    assert report['status'] == status
    assert ('load' in report['steps']) is (fault in (None, 'loader-failure'))


@pytest.mark.parametrize('problem', [None, 'missing-cell', 'undefined-symbol'])
def test_gcc_reuse_requires_all_nine_clean_loaded_cells(tmp_path, monkeypatch, problem):
    path = tmp_path / 'manifest.json'
    path.touch()
    cells = [{'id': 'clang-O0-none',
              'runtimeLoadAttribution': {'undefinedSymbol': '__builtin_va_arg_pack'}}]
    manifest = {}
    for ident in supplement.GCC_CELLS:
        digest = 'example-' + ident
        elf = SimpleNamespace(undefined_symbols=())
        manifest[ident] = SimpleNamespace(object_elf=elf, elf=elf,
                                          artifact_digest=digest, object_digest=digest)
        cells.append({'id': ident, 'status': 'verified', 'runtimeExitCode': 0, 'artifactDigest': digest})
    if problem == 'missing-cell':
        cells.pop()
    if problem == 'undefined-symbol':
        manifest[supplement.GCC_CELLS[0]].object_elf = SimpleNamespace(
            undefined_symbols=('__builtin_va_arg_pack',))
    monkeypatch.setattr(supplement, 'load_l0_artifact_manifest',
                        lambda *_: SimpleNamespace(targets=manifest))
    report = supplement.gcc_profile(cells, path)
    assert report['status'] == ('not_verified' if problem else 'verified')
    assert len(report['cells']) == 9
