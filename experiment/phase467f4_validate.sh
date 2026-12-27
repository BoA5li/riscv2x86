#!/usr/bin/env bash
# Run only the F4 A/B regression and four independent region probes.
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
: "${LOGDIR:?select a fresh log directory}"
LOGDIR=$(realpath "$LOGDIR")
B="$LOGDIR/backends"
stage=preflight
trap 'rc=$?; echo "STAGE=$stage EXIT_CODE=$rc"; echo "$rc" > "$LOGDIR/exit-code.txt"' EXIT
git rev-parse HEAD
df -h .
"$PY" --version
for p in "$BASE_BACKEND" "$FRONTEND" experiment/corpus/rv64-semantic-corpus-400.zip; do
    test -s "$p" || { echo "Missing $p"; exit 2; }
done
test -x "$FRONTEND"
test ! -e "$B" || { echo "Use a fresh LOGDIR"; exit 2; }
stage=regression
"$PY" -m pytest -q pytools/tests/test_{l2_address_input,l2_static_contract,l2_expression_bindings,phase467d_audit,l3_local_dispatch,l3_discovery,l3_route_prerequisites,l3_bound_observer,l3_static_rmw_link,l3_region_dispatch,l3_memory_trace,l3_control_spec,l3_mixed_control,l3_control_backend}.py --tb=short -rs --junitxml="$LOGDIR/regression.xml"
"$PY" - "$LOGDIR/regression.xml" <<'PY'
import sys
import xml.etree.ElementTree as ET
cases = ET.parse(sys.argv[1]).findall('.//testcase')
if not cases or any(t.find('skipped') is not None for t in cases):
    raise SystemExit('Incomplete regression: check toolchain and test skips')
PY
stage=control
"$PY" -u experiment/phase462_backends.py --base "$BASE_BACKEND" --output "$B" --control-only
stage=memory
"$PY" -u -m riscv2x86_py.l3_memory_backend --base-backend "$BASE_BACKEND" --output "$B/memory" --include-loads
stage=regions
"$PY" -u experiment/phase467f4_regions.py --frontend "$FRONTEND" --backends "$B" --output-parent "$LOGDIR"
stage=complete
df -h .
