#!/usr/bin/env bash
# Run from a Phase440 checkout using an isolated, compatible RV64 GNU toolchain.
set -eu -o pipefail
cd "$(dirname "$0")/.."
: "${PY:?set PY}" "${FRONTEND:?set FRONTEND}" "${OUT:?set OUT to a fresh absolute path}"
[[ "$OUT" == /* && -x "$FRONTEND" && -x "$PY" ]]
mkdir -p "$(dirname "$OUT")"
mkdir "$OUT"
export PYTHONPATH="$PWD/pytools${PYTHONPATH:+:$PYTHONPATH}" PYTHONDONTWRITEBYTECODE=1
exec > >(tee "$OUT/console.log") 2>&1
git rev-parse HEAD
for t in clang riscv64-linux-gnu-gcc riscv64-linux-gnu-as riscv64-linux-gnu-objdump qemu-riscv64; do
    command -v "$t"
    "$t" --version | sed -n '1p'
done
"$PY" -c 'from riscv2x86_py.assemble import _find_llvm_mc; import sys; print("llvm-mc", _find_llvm_mc()); sys.exit(int(not _find_llvm_mc()))'
sha256sum "$FRONTEND" "$(command -v riscv64-linux-gnu-gcc)"
unset RISCV2X86_RVC_COMPAT
"$PY" -m pytest -q pytools/tests/test_rvc*.py pytools/tests/test_l2_static_contract.py \
    pytools/tests/test_l2_expression_bindings.py pytools/tests/test_l2_zero_operand.py -rs
"$PY" experiment/phase439_cr_control.py --out "$OUT/input"
mv "$OUT/input/inventory.json" "$OUT/inventory.json"
# Same source, frontend, PATH and flags for both arms. Never overwrite old runs.
batch() {
    local name=$1 rc=0
    "$PY" -m riscv2x86_py.automatic_batch_cli --input "$OUT/input" --frontend "$FRONTEND" \
        --output-directory "$OUT/$name" --closed-program --jobs 1 --timeout-seconds 600 || rc=$?
    echo "$rc" > "$OUT/$name.exit"
    [[ "$rc" -le 1 && -s "$OUT/$name/batch-evaluation.json" ]]
}
batch baseline
export RISCV2X86_RVC_COMPAT=1
"$PY" experiment/phase440_rvc_check.py --input "$OUT/input" --frontend "$FRONTEND" --out "$OUT/check"
batch adapted
"$PY" - "$OUT" <<'PY'
from collections import Counter
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
inventory = json.loads((root/'inventory.json').read_text())['records']
expected = {r['case']: r for r in inventory}
def load(name):
    d = json.loads((root/name/'batch-evaluation.json').read_text())
    print(name, d['statusCounts'], d['programValidationCounts'], d.get('reasonCodeCounts'))
    cases = {c['caseId']: c for c in d['cases']}
    if set(cases) != set(expected) or len(d['cases']) != len(expected):
        raise SystemExit('Unexpected case set')
    return cases
a, b = load('baseline'), load('adapted')
print('Transitions', Counter((a[k]['status'], b[k]['status']) for k in a))
errors = []
for k, c in b.items():
    if c['status'] != 'verified':
        print(k, c['status'], c['reasonCodes'])
        continue
    path = (root/'adapted'/c['resultPath']).parent/'work/translation-work/translated_report.json'
    findings = json.loads(path.read_text())['findings']
    mapped = []
    for f in findings:
        proof = ((f.get('approvalArtifact') or {}).get('compilerInterfaceContract') or {}).get('rvcMapping')
        if proof:
            rel = proof['relation']
            mapped.append(dict(line=f['fragment']['line'], function=f['fragment']['enclosingFunction'],
                               instruction=f['fragment']['rawAsmText'].split()[0],
                               constraints=rel['outputs'] + rel['inputs']))
    if (mapped != expected[k]['sites'] or any(c['programValidationLevels'][level] != 'verified'
                                              for level in ('L0', 'L1', 'L2'))):
        errors.append(k)
print('Verified cases with inconsistent evidence', errors)
if errors:
    raise SystemExit(2)
PY
