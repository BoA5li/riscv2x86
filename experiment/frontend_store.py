"""Install a pinned executable outside disposable worktrees and record each run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

PIN = '9c8f5455d68fbbc35c5f377abd74778fbd4606dda22db3e4fcfae21d80ed96eb'
KEYS = {'CMAKE_BUILD_TYPE','CMAKE_C_COMPILER','CMAKE_CXX_COMPILER','LLVM_DIR','Clang_DIR',
        'CMAKE_C_FLAGS','CMAKE_CXX_FLAGS','CMAKE_CXX_FLAGS_RELEASE','CMAKE_EXE_LINKER_FLAGS'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked(path, pin):
    if not path.is_file():
        raise ValueError(f'FRONTEND_MISSING {path}')
    if not os.access(path, os.X_OK):
        raise ValueError(f'FRONTEND_NOT_EXECUTABLE {path}')
    data = path.read_bytes()
    if sha(data) != pin:
        raise ValueError(f'FRONTEND_DIGEST_MISMATCH {path} expected={pin} actual={sha(data)}')
    return data


def install(source, dest, pin):
    data = checked(source, pin)
    cache = source.parent / 'CMakeCache.txt'
    settings = {}
    if cache.is_file():
        for line in cache.read_text(errors='replace').splitlines():
            key, _, value = line.partition('=')
            key = key.split(':')[0]
            if key in KEYS:
                settings[key] = value
    dest.parent.parent.mkdir(parents=True, exist_ok=True)
    if not dest.parent.exists():
        with tempfile.TemporaryDirectory(dir=dest.parent.parent) as tmp:
            path = Path(tmp) / dest.name
            path.write_bytes(data)
            path.chmod(0o555)
            (path.parent/'install.json').write_text(json.dumps(dict(
                source=str(source), sha256=pin, observedCMakeCache=settings,
                buildCommitVerified=False), indent=2))
            path.parent.rename(dest.parent)
    checked(dest, pin)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--store', type=Path, required=True)
    parser.add_argument('--sha256', default=PIN)
    parser.add_argument('--install', type=Path)
    parser.add_argument('--frontend', type=Path)
    parser.add_argument('--backend', type=Path)
    parser.add_argument('--record', type=Path)
    args = parser.parse_args()
    pin = args.sha256
    if not re.fullmatch('[0-9a-f]{64}', pin):
        raise ValueError('INVALID_FRONTEND_PIN')
    dest = args.store.resolve()/pin/'riscv2x86'
    if args.install:
        install(args.install.resolve(), dest, pin)
    path = args.frontend.resolve() if args.frontend else dest
    checked(path, pin)
    record = dict(frontend=str(path), sha256=pin, python=sys.version.split()[0])
    if path == dest:
        meta = json.loads((dest.parent/'install.json').read_text())
        if meta.get('sha256') != pin:
            raise ValueError('FRONTEND_INSTALL_METADATA_MISMATCH')
        record['installation'] = meta
    if args.backend:
        backend = args.backend.resolve()
        if not backend.is_file() or not backend.stat().st_size:
            raise ValueError(f'BASE_BACKEND_MISSING_OR_EMPTY {backend}')
        raw = backend.read_bytes()
        manifest = json.loads(raw)
        if not isinstance(manifest, dict) or not manifest.get('backendIdentity'):
            raise ValueError(f'BASE_BACKEND_INVALID {backend}')
        record.update(baseBackend=str(backend), manifestSHA256=sha(raw),
                      backendIdentity=manifest['backendIdentity'])
    if args.record:
        record['experimentCommit'] = subprocess.check_output(
            ['git','rev-parse','HEAD'], text=True).strip()
        with args.record.open('x') as out:
            json.dump(record, out, indent=2)
    print(path)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f'PREFLIGHT_ERROR {exc}', file=sys.stderr)
        sys.exit(2)
