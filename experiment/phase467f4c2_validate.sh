#!/usr/bin/env bash
# Run five original local RMW cases through public dispatch and replay.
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
source experiment/frontend_preflight.sh full
mkdir "$D/input"
"$PY" - "$D/input" <<'PY'
import hashlib, sys, zipfile
from pathlib import Path
src=Path('experiment/corpus/rv64-semantic-corpus-400.zip')
if hashlib.sha256(src.read_bytes()).hexdigest()!='aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e':
    raise SystemExit('Corpus mismatch')
out=Path(sys.argv[1])
with zipfile.ZipFile(src) as archive:
    for i in (55,58,127,134,331):
        name,=[n for n in archive.namelist() if Path(n).name==f'case_{i:03d}.c']
        (out/Path(name).name).write_bytes(archive.read(name))
PY
stage=tests
"$PY" -m pytest -q pytools/tests/test_{l3_fence_dispatch,l3_local_sync_evidence,l3_route_prerequisites,l3_local_dispatch,l3_region_dispatch,l3_atomic_trace,l3_atomic_eligibility,l3_static_rmw_link,local_rmw_probe,l3_bound_observer,l2_address_input}.py -rs --tb=short --junitxml="$D/regression.xml"
"$PY" - "$D/regression.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
cases=ET.parse(sys.argv[1]).findall('.//testcase')
if not cases or any(t.find('skipped') is not None for t in cases):
    raise SystemExit('Incomplete regression: inspect skips')
PY
stage=backends
if [[ -n ${RV2X86_RMW_BACKENDS:-} ]]; then
    B=$(realpath -e "$RV2X86_RMW_BACKENDS")
    echo "Validating existing RMW backends: $B"
    "$PY" -u experiment/phase462_backends.py --base "$BASE_BACKEND" --output "$B" --validate-only
else
    "$PY" -u experiment/phase462_backends.py --base "$BASE_BACKEND" --output "$B"
fi
stage=dispatch
rc=0
"$PY" -u -m riscv2x86_py.automatic_batch_cli auto-local --closed-program --input "$D/input"  --frontend "$FRONTEND" --backends "$B" --output-directory "$D/auto" --jobs "$RV2X86_JOBS" --timeout-seconds 600 || rc=$?
echo "DISPATCH_EXIT_CODE=$rc"
"$PY" - "$D/auto" "$rc" <<'PY'
import json,sys
from pathlib import Path
root=Path(sys.argv[1])
for path in root.glob('*/batch/batch-evaluation.json'):
    for row in json.loads(path.read_text())['cases']:
        print(path.parents[1].name,row['caseId'],row['status'],row.get('programValidationLevels'),row.get('reasonCodes'))
p=root/'summary.json'
if not p.is_file(): raise SystemExit(int(sys.argv[2]) or 3)
s=json.loads(p.read_text())
print(json.dumps(s,indent=2))
from riscv2x86_py.l3_sync_obligations import FAMILY_REQUIRED
from riscv2x86_py.l3_trace_support import identity
expected={f'case_{i:03d}':('local-atomic' if i in (55,58) else 'local-lrsc')
          for i in (55,58,127,134,331)}
if (int(sys.argv[2]) or not s['allPassed'] or s['errors'] or s['unverifiedDeclaredProperties']
    or set(s['cases'])!=set(expected) or s['statusCounts']!={'verified':5}
    or s['verifiedRoutes']!={'local-atomic':2,'local-lrsc':3}
    or s['verifiedProperties']!={'memory.fragment-access':5,'synchronization.fragment-events':5,'control.fragment-events':3}
    or s['aggregateCoverage']!={'discovery':'verified','local-atomic':'verified','local-lrsc':'verified'}):
    raise SystemExit(int(sys.argv[2]) or 3)
seen=set()
for route in sorted(set(expected.values())):
    folder=root/route/'batch'
    for row in json.loads((folder/'batch-evaluation.json').read_text())['cases']:
        key=row['caseId']
        if key in seen or expected[key]!=route or row['programValidationLevels']['L3']!='verified':
            raise SystemExit('Unexpected result '+key)
        seen.add(key)
        attempt,=json.loads((folder/row['resultPath']).read_text())['attempts']
        layer,=[l for l in attempt['validation']['layers'] if l['level']=='L3']
        detail=json.loads(layer['detail'])
        sync=detail['comparison']['synchronization.fragment-events']
        items=sync['subpropertyResults']
        if (detail['providerId']!=route or sync['status']!='verified'
            or sync['physicalMemoryOrderMeasured'] is not False or sync['concurrentLinearizabilityClaimed'] is not False
            or set(items)!=FAMILY_REQUIRED['atomic-rmw']
            or any(v['status']!='verified' or v['evidenceIdentity']!=identity(v['evidence']) for v in items.values())):
            raise SystemExit('Invalid synchronization evidence '+key)
        print(key,route,items['sync.ordering-contract']['evidence']['requested'],sorted(items))
if seen!=set(expected): raise SystemExit('Incomplete pilot')
print('F4C2 RMW PILOT PASS: 5 cases, 20 synchronization checks')
PY
stage=complete
