#!/usr/bin/env bash
# Run each stage from the same shell. Never overwrite the original backend.
set -euo pipefail
cd "$(dirname "$0")/.."
root=/root/src/poc_trans/path_b
py="$root/riscv2x86/.venv-l2/bin/python3"
export PYTHONPATH="$PWD/pytools" PYTHONDONTWRITEBYTECODE=1
export RISCV2X86_TEST_FRONTEND="$root/riscv2x86-phase436/build-phase436-FDiM69/riscv2x86"
export RV2X86_SYSTEM_CLANG=/usr/bin/clang-10
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-/opt/ghidra_11.2_PUBLIC}"
export PATH="/usr/lib/llvm-10/bin:$root/riscv2x86/.venv-l2/bin:$PATH"
previous="$root/riscv2x86-phase450/experiment/results/phase450-full400-lpdk3o9_"
stage=${1:-focused}
mkdir -p experiment/results
logs=$(mktemp -d "$PWD/experiment/results/phase452-$stage-XXXXXX")
echo "LOGDIR=$logs"
git rev-parse HEAD | tee "$logs/commit.txt"
df -h .
test -x "$RISCV2X86_TEST_FRONTEND"
function phase452_tests() {
    "$py" -m pytest -q -rs --tb=short --junitxml="$logs/results.xml" "$@" 2>&1 | tee "$logs/tests.log"
    "$py" - "$logs/results.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1])
skipped = [c.get('name') for c in root.iter('testcase') if c.find('skipped') is not None]
if skipped:
    raise SystemExit(f"Stage incomplete, skipped: {skipped}")
PY
}
case "$stage" in
    focused)
        phase452_tests pytools/tests/test_{atomic_interface_address,static_discovery,l2_static_contract,l2_asm_goto_authority,l2_program_evidence,l2_stage11_lifecycle}.py ;;
    production)
        phase452_tests pytools/tests/test_l2_real_production_chain.py ;;
    l2)
        phase452_tests pytools/tests/test_l2*.py pytools/tests/test_atomic_interface_address.py pytools/tests/test_static_discovery.py ;;
    environment)
        : "${RV2X86_CONTROLLED_QEMU_MANIFEST:?Restore the Phase445 TIME manifest path}"
        : "${RV2X86_CONTROLLED_QEMU_RUNNER_JSON:?Restore the Phase445 TIME runner JSON}"
        test -f "$RV2X86_CONTROLLED_QEMU_MANIFEST"
        backend="${RV2X86_CONTROLLED_SYSTEM_BACKEND:-$root/riscv2x86-phase445/experiment/results/phase447-validation-F607A3/system-backend/backend.json}"
        test -f "$backend"
        cmake -S . -B build -DCMAKE_C_COMPILER=/usr/bin/gcc -DCMAKE_CXX_COMPILER=/usr/bin/clang++-10 \
            -DPython3_EXECUTABLE="$py" -DLLVM_DIR=/usr/lib/llvm-10/lib/cmake/llvm \
            -DClang_DIR=/usr/lib/llvm-10/lib/cmake/clang 2>&1 | tee "$logs/configure.log"
        cmake --build build --target riscv2x86_runtime_provenance -j2 2>&1 | tee "$logs/runtime.log"
        test -s build/riscv2x86-runtime-build.json
        "$py" -m riscv2x86_py.controlled_system_backend upgrade-backend --backend "$backend" \
            --output "$logs/system-backend" 2>&1 | tee "$logs/backend.log"
        export RV2X86_CONTROLLED_SYSTEM_BACKEND="$logs/system-backend/backend.json"
        phase452_tests pytools/tests/test_controlled_{system,time}_production.py ;;
    pilot|full)
        "$py" -u experiment/phase451_retest.py --baseline "$previous" --run "$stage" --jobs 2 2>&1 | tee "$logs/console.log" ;;
    *) echo "Expected focused, production, l2, environment, pilot or full"; exit 2 ;;
esac
echo "PASS $stage"
