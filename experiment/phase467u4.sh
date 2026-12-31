#!/usr/bin/env bash
# Run from clean Q checkout. All logs and this script must be outside results.
set -euo pipefail
umask 077
A=$(realpath -e "$1")
B=$(realpath -e "$2")
L=$(realpath -e "$3")
PIN=$4
R=$PWD/experiment/results
S=$B/experiment/results
T=$A/tree
D=$A/supplement-v2
U=$(dirname "$(realpath "$0")")
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/experiment:$PWD/pytools:$PWD"
unset RISCV2X86_RVC_COMPAT
test "$(git rev-parse HEAD)" = e5fe6d99687716ab1e61fbb00cfd40dcb17e42b0
test "$R" != "$S"
for dir in "$A" "$U" "$L"; do
    case "$dir/" in "$R/"*|"$S/"*) exit 2;; esac
done
export GIT_OPTIONAL_LOCKS=0
python -u "$U/phase467u.py" verify --dest "$A" --sha256 "$PIN"
mapfile -t paths < <(python - "$T" "$R" "$S" <<'PY'
import json,sys
from pathlib import Path
t,r,s=map(Path,sys.argv[1:])
def one(pattern):
    p,=(t/str(r).lstrip('/')).glob(pattern)
    return Path('/')/p.relative_to(t)
m,k,p,q,a=[one(z) for z in ('phase467m-*/readiness','phase467k-*/comparison',
    'phase467p4-*/retest','phase467q-*/campaign','phase467r-*/paper-audit')]
def read(p): return json.loads((t/str(p).lstrip('/')).read_bytes())
import hashlib
base=Path(read(q/'backends/control/backend.json')['baseBackendPath'])
assert base.is_relative_to(s) and base.name=='backend.json'
if "sha256:"+hashlib.sha256(base.read_bytes()).hexdigest()!=read(q/"backends/control/backend.json")["baseBackendDigest"]: raise ValueError("base backend drift")
for x in (m,k,p,q,a,base,read(m/'summary.json')['frontend']): print(x)
PY
)
test "${#paths[@]}" = 7
base=${paths[5]}
front=${paths[6]}
corpus=$PWD/experiment/corpus/rv64-semantic-corpus-400.zip
if [[ ! -e "$D" ]]; then
    python -u - "$base" "$S" "$D" "$PIN" <<'PY'
import hashlib,json,shutil,sys
from pathlib import Path
manifest,root,out=map(Path,sys.argv[1:4])
tmp=out.with_suffix('.partial')
def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''): h.update(b)
    return h.hexdigest()
def check(ok,p):
    if not ok: raise ValueError(str(p))
check(manifest.resolve()==manifest and manifest.is_relative_to(root),manifest)
doc=json.loads(manifest.read_bytes())
import os
tmp.mkdir(mode=0o700)
trees=[manifest.parent/n for n in ('source','dependency-preparation','calibration')]
links={}
for tree in trees:
    check(tree.is_dir() and tree.resolve()==tree,tree)
    for f in tree.rglob('*'):
        if f.is_symlink():
            link=os.readlink(f)
            check(not os.path.isabs(link) and f.resolve().is_relative_to(tree),f)
            links[str(Path('results')/f.relative_to(root))]=link
    check(shutil.disk_usage(tmp.parent).free>4*2**30+sum(f.stat().st_size+4096 for f in tree.rglob('*') if not f.is_symlink()),tree)
    shutil.copytree(tree,tmp/'results'/tree.relative_to(root),symlinks=True)
paths={manifest,*(Path(p) for p in doc['files'])}
paths.update(p for tree in trees for p in tree.rglob('*') if not p.is_symlink() and p.is_file())
check(bool(doc['files']),manifest)
hashes={}
for p in sorted(paths):
    check(p.is_absolute() and p.is_file(),p)
    if not p.is_relative_to(root):
        check(p.is_relative_to('/usr') and '..' not in p.parts,p)
        print('HOST',p)
        continue
    check(p.resolve()==p,p)
    check(shutil.disk_usage(tmp).free>4*2**30+p.stat().st_size,p)
    d=tmp/'results'/p.relative_to(root)
    d.parent.mkdir(parents=True,exist_ok=True)
    if not d.exists(): shutil.copy2(p,d)
    h=digest(p)
    check(digest(d)==h,p)
    hashes[str(d.relative_to(tmp))]=h
(tmp/'index.json').write_text(json.dumps(dict(parent=sys.argv[4],links=links,files=hashes),sort_keys=True))
tmp.rename(out)
print('SUPPLEMENT FILES',len(hashes))
PY
fi
sha256sum "$D/index.json" | tee "$L/supplement.sha256"
python - "$D" "$PIN" <<'PY'
import json,sys,hashlib
from pathlib import Path
d=Path(sys.argv[1])
i=json.loads((d/'index.json').read_bytes())
if i['parent']!=sys.argv[2] or not i['files']: raise ValueError('parent')
import os
if {str(p.relative_to(d)):os.readlink(p) for p in (d/'results').rglob('*') if p.is_symlink()}!=i['links']: raise ValueError('links changed')
for name,h in i['files'].items():
    p=d/name
    if not p.resolve().is_relative_to(d) or hashlib.sha256(p.read_bytes()).hexdigest()!=h: raise ValueError(name)
PY
git show fce05cc0788b020ada97ebed4595852d691ed65f:experiment/phase467r_paper.py > "$L/audit.py"
unshare --mount --propagation private bash -seu -- "$T" "$R" "$S" "$D" "$L" "$front" "$corpus" "${paths[@]:0:5}" <<'INNER'
T=$1 R=$2 S=$3 D=$4 L=$5 front=$6 corpus=$7
shift 7
bind_ro() {
    mount --bind "$1" "$2"
    mount -o remount,bind,ro "$2"
    test "$1" -ef "$2"
}
bind_ro "$T$R" "$R"
bind_ro "$D/results" "$S"
bind_ro "$T$front" "$front"
bind_ro "$T$corpus" "$corpus"
echo 'ISOLATED RESULTS MOUNTS READY'
python -u - "$4" <<'CHECK'
import json,sys
from pathlib import Path
from riscv2x86_py.l3_qemu_backend import validate_backend
control=Path(sys.argv[1])/'backends/control/backend.json'
validate_backend(Path(json.loads(control.read_bytes())['baseBackendPath']))
print('ISOLATED BASE BACKEND PASS')
CHECK
python -u "$L/audit.py" --m "$1" --k "$2" --p4 "$3" --out "$4" --report "$L/report"
for f in summary.json programs.csv probes.csv review.csv sources.json; do
    cmp "$5/$f" "$L/report/$f"
    echo "IDENTICAL $f"
done
echo 'ISOLATED RESULTS AUDIT PASS'
INNER
