"""Real RV64 Clang facts and native observer ABI. No controlled QEMU assumed."""
import json
import shutil
import subprocess
import pytest

from riscv2x86_py.automatic_batch_cli import entry_points_from_ast
from riscv2x86_py.compiler_time_scope import validate_scope
from riscv2x86_py.semantic_content import semantic_identity
from riscv2x86_py.time_trace_harness import probe_source

SOURCE = """typedef unsigned long U;
U renamed(U a, U b, U *p) {
    (void)a; (void)b; (void)p;
    U result;
    __asm__ volatile ("csrrs %0,time,zero" : "=r"(result) : );
    return result;
}
"""


def inspect(tmp_path, text, translation_only=False):
    clang = shutil.which('clang-10') or shutil.which('clang')
    if not clang:
        pytest.skip('requires clang')
    source = tmp_path/'counter.c'
    source.write_text(text)
    ast = subprocess.check_output([clang, '--target=riscv64-linux-gnu', '-march=rv64gc',
        '-mabi=lp64d', '-std=gnu11', '-Xclang', '-ast-dump=json', '-fsyntax-only', str(source)])
    _, functions = entry_points_from_ast(json.loads(ast), source, translation_only=translation_only)
    return functions[0]


@pytest.mark.parametrize('old,new', [
    ('(void)a;', '(void)a++;'), ('(void)p;', '(void)*p;'),
    ('(void)b;', '*p=b;'), ('U a,', 'volatile U a,'),
    ('U result;', 'U result=0;'), ('return result;', 'return result+a;'),
    ('U *p)', 'U *p, ...)'), ('U renamed', 'unsigned int renamed'),
    ('(result) : );', '(result) : "r"(b));'),
])
def test_reject_non_inert_signature_or_body(tmp_path, old, new):
    assert old in SOURCE
    assert 'compilerTimeReturnScope' not in inspect(tmp_path, SOURCE.replace(old,new), True)


def test_signature_replay(tmp_path):
    fn = inspect(tmp_path, SOURCE)
    scope = fn['compilerTimeReturnScope']
    assert fn['pointerParameters'] == [2]
    assert scope['parameterTypes'] == ['unsigned long', 'unsigned long', 'unsigned long *']
    fragment = dict(enclosingFunction='renamed', isVolatile=True, outputs=[{'constraint':'=r'}],
        compilerFragmentAuthority=dict(sourceDigest=fn['sourceDigest'], functionIdentity=fn['functionId'],
            fragmentBindingKey=dict(beginOffset=scope['asmBegin'], endOffset=scope['asmEnd'])))
    assert validate_scope(scope, fragment, fn['sourceDigest']) == scope
    for types in ([], ['void); exit(0); //'], ['int']*5):
        changed = dict(scope, parameterTypes=types)
        if types:
            del changed['scopeIdentity']
            changed['scopeIdentity'] = semantic_identity(changed)
        with pytest.raises(ValueError):
            probe_source('renamed', 2, changed)
    with pytest.raises(ValueError):
        probe_source('foreign', 2, scope)


@pytest.mark.parametrize('typ', ['unsigned long','unsigned long long'])
def test_native_typed_call(tmp_path, typ):
    gcc = shutil.which('gcc')
    if not gcc:
        pytest.skip('requires gcc')
    scope = inspect(tmp_path, SOURCE.replace('unsigned long',typ))['compilerTimeReturnScope']
    observer = tmp_path/'observe.c'
    observer.write_text(probe_source('renamed', 2, scope))
    lib = tmp_path/'lib.c'
    lib.write_text(f'typedef {typ} U; U renamed(U a,U b,U *p){{return a||b||p ? 0 : ~0UL;}}')
    subprocess.run([gcc,'-O2','-shared','-fPIC',str(lib),'-o',str(tmp_path/'lib.so')],check=True)
    subprocess.run([gcc,'-O2',str(observer),'-ldl','-o',str(tmp_path/'observe')],check=True)
    rows = subprocess.check_output([str(tmp_path/'observe'),str(tmp_path/'lib.so')],text=True)
    assert rows.splitlines()[1:] == ['0 ffffffffffffffff','1 ffffffffffffffff']
