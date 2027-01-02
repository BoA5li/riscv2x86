#!/usr/bin/env bash
# Run from clean Q checkout. All logs and this script must be outside results.
set -euo pipefail
umask 077
A=$(realpath -e "$1")
B=$(realpath -e "$2")
L=$(realpath -e "$3")
PIN=$4
EXTRA=$5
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
[[ "$EXTRA" =~ ^[a-f0-9]{64}$ ]]
echo "$EXTRA  $D/index.json" | sha256sum -c -
python -u "$U/phase467u.py" verify --dest "$A" --sha256 "$PIN"
mapfile -t paths < <(python - "$T" "$R" "$S" "$D/results" <<'PY'
import json,sys
from pathlib import Path
t,r,s,d=map(Path,sys.argv[1:])
def one(pattern):
    p,=(t/str(r).lstrip('/')).glob(pattern)
    return Path('/')/p.relative_to(t)
m,k,p,q,a=[one(z) for z in ('phase467m-*/readiness','phase467k-*/comparison',
    'phase467p4-*/retest','phase467q-*/campaign','phase467r-*/paper-audit')]
def read(p): return json.loads((t/str(p).lstrip('/')).read_bytes())
import hashlib
base=Path(read(q/'backends/control/backend.json')['baseBackendPath'])
if not base.is_relative_to(s) or '..' in base.parts or base.name!='backend.json': raise ValueError(base)
base=d/base.relative_to(s)
if "sha256:"+hashlib.sha256(base.read_bytes()).hexdigest()!=read(q/"backends/control/backend.json")["baseBackendDigest"]: raise ValueError("base backend drift")
for x in (m,k,p,q,a,base,read(m/'summary.json')['frontend']): print(x)
PY
)
test "${#paths[@]}" = 7
echo "ARCHIVED BASE DIGEST PASS"
front=${paths[6]}
corpus=$PWD/experiment/corpus/rv64-semantic-corpus-400.zip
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
