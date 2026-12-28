import os
from pathlib import Path
import subprocess
import sys
import pytest
import phase462_backends as backends

HERE = Path(__file__).resolve().parent

@pytest.mark.parametrize('value', [None, '1', '2', '4', '', '0', '-1', '2.5', '2 x'])
def test_preflight_jobs(value):
    env = os.environ.copy()
    env.pop('RV2X86_JOBS', None)
    if value is not None:
        env['RV2X86_JOBS'] = value
    run = subprocess.run(['bash','-c',
        'set -eu; PY=true; ROOT=/tmp; LOGDIR=/tmp; sha256sum(){ :; }; '
        'source experiment/frontend_preflight.sh --joint-only; echo "$RV2X86_JOBS"'],
        cwd=HERE.parent, env=env, capture_output=True, text=True)
    if value in (None, '1', '2', '4'):
        assert run.returncode == 0
        assert run.stdout.splitlines()[-1] == (value or '1')
    else:
        assert run.returncode == 2

@pytest.mark.parametrize('mode', ['missing','valid','wrong-parent','stale'])
def test_validate_only(tmp_path, monkeypatch, mode):
    base = tmp_path/'base.json'
    base.write_text('{}')
    root = tmp_path/'backends'
    monkeypatch.setattr(sys,'argv',['prepare','--base',str(base),'--output',str(root),'--validate-only'])
    monkeypatch.setattr(backends.base,'validate_backend',lambda p: {'backendIdentity':'base'})
    calls = []
    for name in ('control','atomic','lrsc'):
        module = getattr(backends,name)
        monkeypatch.setattr(module,'prepare',lambda *a: pytest.fail('unexpected prepare'))
        path = root/name/'backend.json'
        if mode != 'missing':
            path.parent.mkdir(parents=True)
            path.write_text(name)
        def validate(p, n=name):
            calls.append(n)
            parent = base if n=='control' else root/'control/backend.json'
            prefix = 'base' if n=='control' else 'control'
            return {'backendIdentity':n,
                    prefix+'BackendPath':str(base if n=='lrsc' and mode=='wrong-parent' else parent),
                    prefix+'BackendDigest':'changed' if n=='atomic' and mode=='stale' else backends.digest(parent)}
        monkeypatch.setattr(module,'validate',validate)
    if mode=='missing':
        with pytest.raises(FileNotFoundError):
            backends.main()
        assert not root.exists()
    elif mode=='valid':
        backends.main()
        assert calls==['control','atomic','lrsc']
    else:
        with pytest.raises(ValueError,match='Mismatched parent'):
            backends.main()
