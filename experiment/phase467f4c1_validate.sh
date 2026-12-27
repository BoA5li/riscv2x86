#!/usr/bin/env bash
# Run a single standalone RW fence alongside the original bounded corpus cases.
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
mkdir "$D/input"
"$PY" - "$D/input" <<'PY'
import hashlib, sys, zipfile
from pathlib import Path
src=Path('experiment/corpus/rv64-semantic-corpus-400.zip')
if hashlib.sha256(src.read_bytes()).hexdigest()!='aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e':
    raise SystemExit('Corpus mismatch')
out=Path(sys.argv[1])
with zipfile.ZipFile(src) as archive:
    for i in range(135,140):
        name,=[n for n in archive.namelist() if Path(n).name==f'case_{i}.c']
        (out/Path(name).name).write_bytes(archive.read(name))
(out/'ordinary_rw.c').write_text('void observe_order(void) { __asm__ volatile ("fence rw,rw" ::: "memory"); }\n')
PY
stage=tests
"$PY" -m pytest -q pytools/tests/test_{l3_fence_dispatch,l3_fence_trace,l2_fence_ordering_relations,l3_local_dispatch,l3_region_dispatch,l3_atomic_trace,l3_atomic_eligibility,l3_static_rmw_link,local_rmw_probe,l3_bound_observer,l2_address_input}.py -rs --tb=short --junitxml="$D/regression.xml"
"$PY" - "$D/regression.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
cases=ET.parse(sys.argv[1]).findall('.//testcase')
if not cases or any(t.find('skipped') is not None for t in cases):
    raise SystemExit('Incomplete regression: inspect skips')
PY
stage=control
"$PY" -u experiment/phase462_backends.py --base "$BASE_BACKEND" --output "$B" --control-only
stage=fence
"$PY" -u -m riscv2x86_py.l3_fence_backend --control-backend "$B/control/backend.json" --output "$B/fence"
stage=dispatch
rc=0
"$PY" -u -m riscv2x86_py.automatic_batch_cli auto-local --closed-program --input "$D/input"  --frontend "$FRONTEND" --backends "$B" --output-directory "$D/auto" --jobs 1 --timeout-seconds 600 || rc=$?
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
bounded={f'case_{i}' for i in range(135,140)}
if (int(sys.argv[2]) or not s['allPassed'] or s['errors'] or s['unverifiedDeclaredProperties']
    or set(s['cases'])!=bounded|{'ordinary_rw'}
    or any(s['cases'][k]['status']!='bounded_verified' for k in bounded)
    or s['boundedScopes']!={'bounded_closed_program_fence':5}
    or s['verifiedRoutes']!={'fence':1} or s['verifiedProperties']!={'synchronization.fragment-events':1}
    or s['additionalChecks']!={'memory.fragment-access':1}
    or s['aggregateCoverage']!={'discovery':'verified','fence':'verified'}):
    raise SystemExit(int(sys.argv[2]) or 3)
print('F4C1 FENCE PILOT PASS')
PY
stage=complete
