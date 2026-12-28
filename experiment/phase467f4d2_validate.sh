#!/usr/bin/env bash
# Exercise the public dispatcher and independently replay each joint capture.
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
"$PY" -m pytest -q pytools/tests/test_{l3_route_prerequisites,l3_joint_program,l3_joint_fence_context,l3_joint_candidates,l3_local_dispatch,l3_region_dispatch,l3_local_sync_evidence,l2_joint_registry}.py --tb=short -rs --junitxml="$D/regression.xml"
stage=backend
"$PY" -u -m riscv2x86_py.l3_joint_backend --base-backend "$BASE_BACKEND" --output "$B/joint"
stage=dispatch
mkdir "$D/input"
for name in load-add-store load-fence-add-store multi-object-alias redefined-four-views; do
    cp "experiment/inputs/l3-joint-$name.c" "$D/input/"
done
"$PY" -u -m riscv2x86_py.automatic_batch_cli auto-local --closed-program \
    --input "$D/input" --frontend "$FRONTEND" --backends "$B" \
    --output-directory "$D/auto" --jobs "$RV2X86_JOBS" --timeout-seconds 600
stage=acceptance
"$PY" - "$D/auto/summary.json" <<'PY'
import sys,json
from pathlib import Path
s=json.loads(Path(sys.argv[1]).read_bytes())
expected={'l3-joint-load-add-store':(3,2),'l3-joint-load-fence-add-store':(4,3),
          'l3-joint-multi-object-alias':(5,4),'l3-joint-redefined-four-views':(4,4)}
if not (s['allPassed'] and not s['planOnly'] and not s['errors'] and not s['unverifiedDeclaredProperties']
        and s['aggregateCoverage']=={'discovery':'verified','joint':'verified'}
        and s['verifiedRoutes']=={'joint':13} and s['cases'].keys()==expected.keys()
        and s['verifiedProperties']=={'memory.fragment-access':13,'synchronization.fragment-events':2}
        and s['additionalChecks']=={'memory.fragment-access':3}):
    raise SystemExit('Joint coverage mismatch')
for key,(total,n) in expected.items():
    r=s['cases'][key]
    p=r['jointPlan']
    if not (r['status']=='verified' and p['memberCount']==total and p['eligibleCount']==n
            and len(p['contextFragments'])==total-n and r['jointExecution']==dict(captureGroupCount=1,replayVerified=True)):
        raise SystemExit('Joint evidence mismatch: '+key)
    print(key,total,n,r['jointExecution'])
print('JOINT PILOT PASS')
PY
stage=complete
