#!/usr/bin/env bash
set -euo pipefail
root=/root/src/poc_trans/path_b
cd "$root/riscv2x86-phase452"
py="$root/riscv2x86/.venv-l2/bin/python3"
export PYTHONPATH="$PWD/pytools" PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE=0
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-/opt/ghidra_11.2_PUBLIC}"
export RISCV2X86_TEST_FRONTEND="$root/riscv2x86-phase436/build-phase436-FDiM69/riscv2x86"
export RV2X86_SYSTEM_CLANG=/usr/bin/clang-10
export RV2X86_CONTROLLED_SYSTEM_BACKEND="$PWD/experiment/results/phase452-environment-TsFRhp/system-backend/backend.json"
export RV2X86_CONTROLLED_QEMU_MANIFEST="$root/riscv2x86-phase445/experiment/results/phase445-validation-E1fhxE/backend/backend.json"
: "${RV2X86_CONTROLLED_QEMU_RUNNER_JSON:?Restore Phase445 TIME runner in the Phase452 shell}"
base="$PWD/experiment/results/phase451-full-xdnxpi7p"
tools=/root/chipyard/riscv-tools-install/bin
out=$(mktemp -d "$PWD/experiment/results/phase453-control-XXXXXX")
echo "OUT=$out"
trap 'echo "$?" > "$out/exit-code.txt"' EXIT
exec > >(tee "$out/console.log") 2>&1
df -h .; df -i .
git rev-parse HEAD
base_commit=70fe3a4ce41f66c18858d1ddd29aeadef69bbe4e
[[ $(git rev-parse HEAD) == "$base_commit" ]] || { [[ $(git rev-parse HEAD^) == "$base_commit" ]] && [[ $(git diff --name-only "$base_commit" HEAD) == experiment/phase453_validate.sh ]]; } || { echo "Unexpected commit"; exit 2; }
git diff --exit-code --stat HEAD -- pytools experiment runtime src
for f in "$RV2X86_CONTROLLED_SYSTEM_BACKEND" "$RV2X86_CONTROLLED_QEMU_MANIFEST" build/riscv2x86-runtime-build.json; do
  test -s "$f" || { echo "Missing $f"; exit 2; }
done
for f in "$RISCV2X86_TEST_FRONTEND" "$tools"/{qemu-system-riscv64,riscv64-unknown-elf-gcc,riscv64-unknown-elf-objdump}; do
  test -x "$f" || { echo "Missing $f"; exit 2; }
  sha256sum "$f"
done
prefix="/usr/lib/llvm-10/bin:$root/riscv2x86/.venv-l2/bin"
mode=$("$py" - "$prefix" <<'PY'
import os,json,sys
from riscv2x86_py.system_build_profile import compiler_environment
old=json.load(open(os.environ['RV2X86_CONTROLLED_SYSTEM_BACKEND']))['buildProfile']['searchEnvironment']
for mode in ['current','prefix']:
    if compiler_environment()==old:
        print(mode);break
    if mode=='current': os.environ['PATH']=sys.argv[1]+':'+os.environ['PATH']
else: print('refresh')
PY
)
echo "SYSTEM environment: $mode"
if [[ $mode != current ]]; then export PATH="$prefix:$PATH"; fi
"$py" - "$base" "$out" <<'PY'
import sys,json,zipfile,hashlib
from pathlib import Path
base,out=map(Path,sys.argv[1:])
b=json.loads((base/'batch/batch-evaluation.json').read_text())
assert b['batchIdentity']=='sha256:4271f6583b6212abdf18ca5e8fe92957cf8abe9a9ab4dcd2c8e7c3caccd08693'
rows={r['caseId']:r for r in b['cases']}
assert len(rows)==len(b['cases'])==400
z=Path('experiment/corpus/rv64-semantic-corpus-400.zip')
assert hashlib.sha256(z.read_bytes()).hexdigest()=='aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e'
d={}
with zipfile.ZipFile(z) as a:
    for i in range(140,150):
        k=f'case_{i}'; r=rows[k]; data=(base/'input'/(k+'.c')).read_bytes()
        assert data==a.read('rv64-semantic-corpus-400/seeds/'+k+'.c'),k
        assert r['status']==('needs_route' if i<148 else 'unsupported'),k
        d[k]=dict(default=r['status'],source='sha256:'+hashlib.sha256(data).hexdigest(),reasons=r.get('reasonCodes'))
        print(k,r['status'])
(out/'baseline.json').write_text(json.dumps(d,indent=2))
PY
if [[ $mode == refresh ]]; then
 "$py" -m riscv2x86_py.controlled_system_backend upgrade-backend --backend "$RV2X86_CONTROLLED_SYSTEM_BACKEND" --output "$out/system-backend"
 export RV2X86_CONTROLLED_SYSTEM_BACKEND="$out/system-backend/backend.json"
fi
echo "Case 140 retained as default control only"
"$py" -u experiment/phase444_mscratch.py "$out/scratch" "$RISCV2X86_TEST_FRONTEND" "$tools" 2>&1 | tee "$out/scratch.log"
"$py" -m pytest -v -rs --tb=short --basetemp="$out/pytest-work" --junitxml="$out/results.xml" pytools/tests/test_controlled_{time,system}_production.py -k 'case_147 or original' 2>&1 | tee "$out/production.log"
"$py" - "$out" <<'PY'
import json,sys,xml.etree.ElementTree as ET
from pathlib import Path
p=Path(sys.argv[1])
def read(f): return json.loads(f.read_text())
d=read(p/'baseline.json')
d['case_140']['controlled']='not_run: no deployment declaration'
s=read(p/'scratch/scratch-summary.json')
assert not s['errors'] and set(s['matched'])=={f'case_{i}' for i in range(141,147)}
for k,runs in s['matched'].items():
    assert len(runs)==2 and all(r['source']==d[k]['source'] and len(r['observations'])==5 for r in runs),k
    d[k].update(controlled='scratch differential matched',observations=10)
tests=list(ET.parse(p/'results.xml').iter('testcase'))
assert len(tests)==3 and all(not any(t.find(tag) is not None for tag in ('skipped','error','failure')) for t in tests)
routes={'time':'case_147','ecall':'case_148','wfi':'case_149'}
for f in (p/'pytest-work').glob('*/production/run-status.json'):
    if f.parent.parent.is_symlink(): continue
    r=read(f); op,=r['completedRoutes']; k=routes.pop(op)
    assert r['productionAcceptanceComplete'] and not r['blockers']
    batch,=f.parent.glob('*-configured/batch-evaluation.json')
    row,=read(batch)['cases']
    levels=row['programValidationLevels']
    assert row['caseId']==k and row['status']=='verified' and all(levels[l]=='verified' for l in ('L0','L1','L2')),row['caseId']
    d[k].update(controlled=op,levels=levels,runStatus=str(f))
assert not routes,routes
result=json.dumps(d,indent=2)
(p/'comparison.json').write_text(result)
print(result)
PY
echo "PASS controlled comparison (9 executed, 1 default control) OUT=$out"
