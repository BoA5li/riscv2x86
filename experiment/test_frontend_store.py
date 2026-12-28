from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys

import pytest

HERE = Path(__file__).resolve().parent


@pytest.fixture
def setup(tmp_path):
    src = tmp_path/'build'/'riscv2x86'
    src.parent.mkdir()
    src.write_bytes(b'fixture')
    src.chmod(0o755)
    pin = hashlib.sha256(src.read_bytes()).hexdigest()
    store = tmp_path/'tools'
    cmd = [sys.executable, HERE/'frontend_store.py', '--store',store,'--sha256',pin]
    return src,store/pin/src.name,cmd


def run(cmd,*args):
    return subprocess.run([*cmd,*args],capture_output=True,text=True)


def test_durable(setup):
    src,dest,cmd = setup
    cache=src.parent/'CMakeCache.txt'
    cache.write_text('CMAKE_BUILD_TYPE:STRING=Release\nOTHER:STRING=private')
    for _ in range(2):
        assert run(cmd,'--install',src).returncode==0
    cache.unlink()
    src.unlink()
    src.parent.rmdir()
    assert run(cmd).stdout.strip()==str(dest)
    assert json.loads((dest.parent/'install.json').read_text())['observedCMakeCache']=={'CMAKE_BUILD_TYPE':'Release'}
    dest.chmod(0o755)
    dest.write_bytes(b'changed')
    assert 'DIGEST_MISMATCH' in run(cmd).stderr


def test_missing(setup):
    src,dest,cmd=setup
    assert 'FRONTEND_MISSING' in run(cmd).stderr
    src.chmod(0o644)
    assert 'NOT_EXECUTABLE' in run(cmd,'--install',src).stderr
    assert not dest.exists()


def test_bad_backend(setup):
    src,dest,cmd=setup
    assert 'BASE_BACKEND_MISSING' in run(cmd,'--frontend',src,'--backend',dest).stderr
    invalid=src.parent/'backend.json'
    invalid.write_text('{}')
    assert 'BASE_BACKEND_INVALID' in run(cmd,'--frontend',src,'--backend',invalid).stderr


@pytest.mark.parametrize('mode',['full','--joint-only'])
def test_shell(setup,mode):
    src,dest,cmd=setup
    assert run(cmd,'--install',src).returncode==0
    tmp=src.parent
    subprocess.run(['git','init','-q'],cwd=tmp,check=True)
    subprocess.run(['git','-c','user.name=test','-c','user.email=test@localhost',
                    'commit','--allow-empty','-qm','test'],cwd=tmp,check=True)
    (tmp/'experiment').symlink_to(HERE)
    env=dict(os.environ,PY=sys.executable,LOGDIR=str(tmp),BASE_BACKEND=str(tmp/'missing'),
             FRONTEND_STORE=str(dest.parent.parent),FRONTEND_SHA256=cmd[-1],FRONTEND='')
    res=subprocess.run(['bash','-ec','source experiment/frontend_preflight.sh "$1"; test -x "$FRONTEND"',
                        'test',mode],env=env,cwd=tmp,capture_output=True,text=True)
    if mode=='full':
        assert res.returncode==2 and 'BASE_BACKEND_MISSING' in res.stderr
    else:
        assert res.returncode==0
        assert json.loads((tmp/'environment.json').read_text())['frontend']==str(dest)
