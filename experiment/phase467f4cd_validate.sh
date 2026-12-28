#!/usr/bin/env bash
# Separate replayed local execution from static joint planning.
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
case "${1:-full}" in
    full) ;;
    --joint-only) mkdir -p "$D/rmw/backends" ;;
    *) echo 'Expected full or --joint-only'; exit 2 ;;
esac
if [[ ${1:-full} == full ]]; then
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
fi
stage=joint-discovery
mkdir "$D/input"
for file in load-add-store load-fence-add-store multi-object-alias redefined-four-views; do
    cp "experiment/inputs/l3-joint-$file.c" "$D/input/"
done
rc=0
"$PY" -u -m riscv2x86_py.automatic_batch_cli auto-local --closed-program --plan-only \
    --input "$D/input" --frontend "$FRONTEND" --backends "$D/rmw/backends" \
    --output-directory "$D/joint" --jobs "$RV2X86_JOBS" --timeout-seconds 600 || rc=$?
echo "JOINT_PLAN_DISPATCH_EXIT_CODE=$rc"
if [[ -s "$D/joint/discovery/batch/batch-evaluation.json" ]]; then
    "$PY" experiment/joint_l2_report.py "$D" > "$D/joint-l2.log" || echo "L2 diagnostics unavailable"
    cat "$D/joint-l2.log"
fi
"$PY" - "$D/joint/summary.json" "$rc" <<'PY'
import json,sys
from pathlib import Path
from riscv2x86_py import l2_compiler_interface as interface
s=json.loads(Path(sys.argv[1]).read_text())
batch=Path(sys.argv[1]).parent/'discovery/batch'
rows=json.loads((batch/'batch-evaluation.json').read_text())['cases']
expected={'l3-joint-load-add-store':3,'l3-joint-load-fence-add-store':4,
          'l3-joint-multi-object-alias':5,'l3-joint-redefined-four-views':4}
if len(rows)!=len(expected) or set(s['cases'])!=set(expected) or {r['caseId'] for r in rows}!=set(expected):
    raise SystemExit('Joint pilot membership changed')
static_ok=True
for row in rows:
    result=json.loads((batch/row['resultPath']).read_text())
    manifest=result['translationEvaluationLink'].get('l2Requirements') or {}
    if manifest.get('schemaVersion')!=interface.REQUIREMENTS:
        print(row['caseId'],'Unexpected L2 schema',manifest.get('schemaVersion'))
        static_ok=False
        continue
    checks=interface.audit_checks(result,manifest['requirements'])
    print(row['caseId'],'L2 interface',dict(checks))
    static_ok &= (not checks['invalid'] and checks['required']==checks['verified']
                  and checks['requiredFragments']==checks['resultFragments']==expected[row['caseId']])
ok=(static_ok and sys.argv[2]=='3' and s['planOnly'] and not s['allPassed'] and not s['errors']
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
