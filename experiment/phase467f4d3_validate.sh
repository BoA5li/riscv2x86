#!/usr/bin/env bash
# Mixed discovery and acceptance audit using only the public dispatcher.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=${ROOT:-/root/src/poc_trans/path_b}
PY=${PY:-$ROOT/riscv2x86/.venv-l2/bin/python3}
BASE_BACKEND=${BASE_BACKEND:-$ROOT/riscv2x86/experiment/results/phase322-gmp-l3-diagnostic-FlVbfc/backend/backend.json}
export PYTHONPATH="$PWD/pytools"
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-/opt/ghidra_11.2_PUBLIC}"
export RV2X86_TEST_RISCV_CC="${RV2X86_TEST_RISCV_CC:-/usr/bin/riscv64-linux-gnu-gcc}"
export RV2X86_SYSTEM_CLANG="${RV2X86_SYSTEM_CLANG:-/usr/lib/llvm-10/bin/clang}"
: "${LOGDIR:?set LOGDIR to a new directory}"
D=$(realpath "$LOGDIR")
B="$D/backends"
stage=preflight
trap 'rc=$?; echo "STAGE=$stage EXIT_CODE=$rc"; echo "$rc" > "$D/exit-code.txt"' EXIT
git rev-parse HEAD
df -h .
source experiment/frontend_preflight.sh "$@"
test -x "$RV2X86_SYSTEM_CLANG"
export PATH="$(dirname "$RV2X86_SYSTEM_CLANG"):$PATH"
stage=tests
"$PY" -m pytest -q pytools/tests/test_{l3_route_prerequisites,l3_joint_program,l3_joint_fence_context,l3_joint_candidates,l3_local_dispatch,l3_region_dispatch,l3_local_sync_evidence,l2_joint_registry,l3_fence_dispatch,l3_discovery,l3_discovery_coverage}.py --tb=short -rs --junitxml="$D/regression.xml"
"$PY" - "$D/regression.xml" <<'PY'
import sys,xml.etree.ElementTree as ET
rows=ET.parse(sys.argv[1]).findall('.//testcase')
if not rows or any(r.find('skipped') is not None for r in rows):
    raise SystemExit('Inspect missing test prerequisites')
PY
stage=inputs
"$PY" - "$D" <<'PY'
from pathlib import Path
import sys,zipfile,hashlib,json
sys.path.insert(0,'experiment')
from phase467f4_regions import PROBES, CORPUS
root=Path(sys.argv[1])
out=root/'input'
out.mkdir()
oracle={}
def add(name,data,route,n):
    (out/(name+'.c')).write_bytes(data)
    oracle[name]=[route,n]
archive=Path('experiment/corpus/rv64-semantic-corpus-400.zip')
if hashlib.sha256(archive.read_bytes()).hexdigest()!=CORPUS:
    raise SystemExit('corpus mismatch')
with zipfile.ZipFile(archive) as z:
    for route,ids in [('control',[13,37]),('projection',[46,161,173,175]),
                      ('local-atomic',[55,58]),('local-lrsc',[127,134,331])]:
        for i in ids:
            key=f'case_{i:03d}'
            name,=[p for p in z.namelist() if Path(p).name==key+'.c']
            add(key,z.read(name),route,2 if i==175 else 1)
for key,data in PROBES.items():
    add(key,data,'memory',1)
for suffix,n in [('load-add-store',2),('load-fence-add-store',3),('multi-object-alias',4),('redefined-four-views',4)]:
    key='l3-joint-'+suffix
    add(key,Path('experiment/inputs',key+'.c').read_bytes(),'joint',n)
add('register_only',b'''unsigned long increment(unsigned long x) {
    unsigned long y;
    __asm__ volatile ("addi %0,%1,1" : "=r"(y) : "r"(x));
    return y;
}
''',None,0)
(root/'expected.json').write_text(json.dumps(oracle,indent=2))
PY
stage=backends
"$PY" -u experiment/phase462_backends.py --base "$BASE_BACKEND" --output "$B"
"$PY" -u -m riscv2x86_py.l3_memory_backend --base-backend "$BASE_BACKEND" --output "$B/memory" --include-loads
"$PY" -u -m riscv2x86_py.l3_joint_backend --base-backend "$BASE_BACKEND" --output "$B/joint"
stage=dispatch
"$PY" -u -m riscv2x86_py.automatic_batch_cli auto-local --closed-program \
    --input "$D/input" --frontend "$FRONTEND" --backends "$B" \
    --output-directory "$D/auto" --jobs "$RV2X86_JOBS" --timeout-seconds 600
stage=acceptance
"$PY" - "$D" <<'PY'
from pathlib import Path
import json,sys
root=Path(sys.argv[1])
s=json.loads((root/'auto/summary.json').read_bytes())
oracle=json.loads((root/'expected.json').read_bytes())
mem,ctrl,sync='memory.fragment-access','control.fragment-events','synchronization.fragment-events'
props={mem:25,ctrl:5,sync:7}
routes={'memory':2,'control':2,'projection':5,'local-atomic':2,'local-lrsc':3,'joint':13}
ledger=s['propertyAcceptance']
if not (s['allPassed'] and not s['planOnly'] and not s['errors'] and s['cases'].keys()==oracle.keys()
        and s['aggregateCoverage']==dict.fromkeys(['discovery',*routes],'verified')
        and s['verifiedRoutes']==routes and s['verifiedProperties']==props
        and s['additionalChecks']=={mem:5} and ledger['declared']==ledger['accepted']==props
        and not any(ledger[k] for k in ('pending','unknownDemandCases','bounded','fenceAnchors'))):
    raise SystemExit('Mixed coverage mismatch')
for key,(route,n) in oracle.items():
    r=s['cases'][key]
    expected={}
    if route in ('memory','projection','local-atomic','local-lrsc','joint'): expected[mem]=n
    if route in ('control','local-lrsc'): expected[ctrl]=n
    if route in ('local-atomic','local-lrsc') or key in ('l3-joint-load-fence-add-store','l3-joint-multi-object-alias'):
        expected[sync]=1
    if not (r['status']==('verified' if n else 'not_applicable') and r['demand']==expected
            and list(r['routes'].values())==[route]*n and r['members']):
        raise SystemExit('Unexpected classification: '+key)
    print(key,r['status'],r['demand'])
print('F4D3 MIXED PILOT PASS')
PY
stage=complete
