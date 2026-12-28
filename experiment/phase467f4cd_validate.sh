#!/usr/bin/env bash
# Separate replayed local execution from static joint planning.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=${ROOT:-/root/src/poc_trans/path_b}
PY=${PY:-$ROOT/riscv2x86/.venv-l2/bin/python3}
FRONTEND=${FRONTEND:-$ROOT/riscv2x86-phase436/build-phase436-FDiM69/riscv2x86}
BASE_BACKEND=${BASE_BACKEND:-$ROOT/riscv2x86/experiment/results/phase322-gmp-l3-diagnostic-FlVbfc/backend/backend.json}
export PYTHONPATH="$PWD/pytools" RISCV2X86_TEST_FRONTEND="$FRONTEND"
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
test -x "$FRONTEND" && test -s "$BASE_BACKEND" || { echo 'Missing frontend or base backend'; exit 2; }
stage=tests
"$PY" -m pytest -q pytools/tests/test_{l3_local_sync_evidence,l3_joint_candidates,l3_local_dispatch,l3_region_dispatch}.py -rs --tb=short
stage=rmw
mkdir "$D/rmw"
LOGDIR="$D/rmw" bash experiment/phase467f4c2_validate.sh
stage=retry
"$PY" - "$D/rmw/auto/local-lrsc/batch" <<'PY'
import json,sys
from pathlib import Path
root=Path(sys.argv[1])
seen=set()
for row in json.loads((root/'batch-evaluation.json').read_text())['cases']:
    key=row['caseId']
    if key in seen: raise SystemExit('duplicate LR/SC case')
    seen.add(key)
    attempt,=json.loads((root/row['resultPath']).read_text())['attempts']
    layer,=[l for l in attempt['validation']['layers'] if l['level']=='L3']
    detail=json.loads(layer['detail'])
    c=detail['comparison']['control.fragment-events']
    if c['coverageScope']!='observed-paths-only' or c['retryCountEqualityClaimed'] is not False:
        raise SystemExit('invalid retry scope')
    for side in ('source','target'):
        n=[x['attempts'] for x in detail['platformReports'][side]['facts']['attempts']]
        if not n or any(type(x)!=int or x<1 for x in n): raise SystemExit('invalid attempts')
        expected=dict(sampleCount=len(n),firstAttemptSuccess=n.count(1),retriedSamples=len(n)-n.count(1),
                      retryEvents=sum(x-1 for x in n),maxAttempts=max(n),failurePathObserved=max(n)>1)
        print(key,side,expected)
        if json.dumps(expected,sort_keys=True)!=json.dumps(c['retryCoverage'][side],sort_keys=True):
            raise SystemExit('retry coverage mismatch')
if seen!={'case_127','case_134','case_331'}: raise SystemExit('missing retry case')
print('F4C3 RETRY REPORT PASS')
PY
stage=joint-discovery
mkdir "$D/input"
for file in load-add-store load-fence-add-store multi-object-alias redefined-four-views; do
    cp "experiment/inputs/l3-joint-$file.c" "$D/input/"
done
rc=0
"$PY" -u -m riscv2x86_py.automatic_batch_cli auto-local --closed-program --plan-only \
    --input "$D/input" --frontend "$FRONTEND" --backends "$D/rmw/backends" \
    --output-directory "$D/joint" --jobs 1 --timeout-seconds 600 || rc=$?
echo "JOINT_PLAN_DISPATCH_EXIT_CODE=$rc"
"$PY" - "$D/joint/summary.json" "$rc" <<'PY'
import json,sys
from pathlib import Path
s=json.loads(Path(sys.argv[1]).read_text())
ok=(sys.argv[2]=='3' and s['planOnly'] and not s['allPassed'] and not s['errors']
    and s['aggregateCoverage']=={'discovery':'verified'} and len(s['cases'])==4)
for key,r in s['cases'].items():
    p=r.get('jointPlan',{})
    print(key,r.get('status'),r.get('error'),r.get('reasons'),p)
    ok &= (r['status']=='blocked' and r.get('error')=='L3_JOINT_EXECUTION_NOT_CONNECTED'
           and p.get('executionAttempted') is False and p.get('semanticApproval') is False
           and p['eligibleCount']>0 and p['eligibleCount']+len(p['contextFragments'])==p['memberCount'])
if not ok: raise SystemExit(3)
print('F4D1 STATIC CANDIDATES PASS (execution not tested)')
PY
stage=complete
