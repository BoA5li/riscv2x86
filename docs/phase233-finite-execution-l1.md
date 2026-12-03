# Phase233: finite program execution consistency is L1

Branch: `phase233-l1-finite-execution`.
Base: Phase232 `b648219e5f37c879069a5f7ac84611fcf9da44f5`.

## Agreed boundary

L1 runs the original source program under QEMU and the translated program
natively with corresponding logical inputs and declared execution conditions.
It compares exit status and stdout/stderr bytes for every declared case. Values,
intermediate results, call results, memory outcomes or inline-assembly outputs
are compared when the existing test entry/driver exposes them in those outputs
or checks them itself. This change does NOT automatically instrument every C
variable, physical register or instruction trace.

New original captured-project requests explicitly use
`l1Policy: finite-execution-consistency.v1`. They do not invoke machine inventory,
function SMT proof, compiler interface witnesses or the seven whole-program
proof obligations as L1 gates. The default project-corpus diagnostic graph also
omits the machine-inventory job. Independent proof modules and old unmarked
proof receipts are retained separately for compatibility; no old receipt is
silently relabeled as a new finite test result.

The finite comparison receipt still checks the actual build artifacts, declared
case commands/environments, retained logs, completeness and comparison results.
Its independent checker recomputes results; an edited success flag does not
pass. No translator, candidate generator or separate translation route is added.
L0, L2 and intent-driven L3 retain their existing separate policies.

- All declared valid comparisons match: L1 `verified` in the finite-suite scope.
- Valid source and target results differ, including a target crash or wrong exit:
  L1 `failed`. A difference is retained even if another case times out.
- Missing cases, invalid reference execution, timeout, truncated logs or unavailable
  execution: `inconclusive` unless a separate valid counterexample already failed.
- An explicitly expected rejected-input exit (e.g. 2) is a normal comparison.
  Both sides crashing outside the reference exit domain is not a pass.

`programEquivalenceProved`, `semanticApproval` and instruction coverage are not
turned true by passing finite tests. Program success and actual execution of a
selected asm instance remain distinct observations. This matters for the current
GMP finding, whose selected source branch is excluded under the retained context.

## Inputs and test count

This revision reuses the case list/test entry from the existing manifest. With
unchanged Phase225 inputs this is still the two GMP project cases (seeds 42/43),
not an automatically enlarged corpus. The existing seeded GMP test entry owns
its random inputs. Do not claim generic random input generation for arbitrary C
interfaces, stdin, pointers or files: those require a declared driver/input recipe.

A suitable declared suite mixes valid boundary cases, reproducible legal random
cases, and rejected-input cases with defined error handling. Two sides must get
the same logical inputs; the same seed is useful only if the input generator is
known to yield corresponding values. No-input programs use empty argument lists
and as many uniquely named repeated cases as configured. Do not pass arbitrary
invalid pointers or undefined-behavior inputs as functional-equivalence evidence.

## Implementation verification

The local 68-module run passed 859 tests with 3 missing-cross-tool skips in
501.60 s. After preserving the no-inventory policy during configuration replans,
the affected execution, configuration, corpus and request tests passed 81 tests
with 1 cross-tool skip in 148.52 s. The focused execution/receipt tests also
passed 24 tests with 1 skip under Z3 4.13. The final CI matrix is independent;
local skips do not count as real RV/QEMU execution passing. No fresh GMP corpus
run or end-to-end speedup is claimed from these host checks.

## 1. Fresh worktree/results

Use the existing dependency-equipped interpreter and restore the existing
Phase225 manifest/recorded PATH. New paths avoid PREP_ROOT and old receipt reuse.

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
export PHASE233_PYTHON="${PHASE232_PYTHON:-$(python3 -c 'import sys; print(sys.executable)')}"
test -x "$PHASE233_PYTHON"
test -s "${PHASE225_PARENT:?restore Phase225 directory}/manifest.json"
test -n "${PHASE225_RECORDED_PATH:?restore recorded PATH}"
git -C "$REPO" fetch origin phase233-l1-finite-execution
PHASE233_TOOLING=$(mktemp -d "$REPO/experiment/results/tooling-phase233-XXXXXX") && export PHASE233_TOOLING
git -C "$REPO" worktree add --detach "$PHASE233_TOOLING" origin/phase233-l1-finite-execution
git -C "$PHASE233_TOOLING" rev-parse HEAD
PHASE233_PARENT=$(mktemp -d "$REPO/experiment/results/phase233-XXXXXX") && export PHASE233_PARENT
export PYTHONPATH="$PHASE233_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE233_CLI="$PHASE233_TOOLING/experiment/automate_native_project.py"
printf 'PHASE233_PARENT=%s\n' "$PHASE233_PARENT"
```

## 2. Focused L1 tests, then complete regression

The focused native fixtures explicitly forbid the machine/function/program proof
producers and demonstrate that actual finite execution still passes and readback
rejects forged statuses. They are host tests, not guest execution claims. The
real cross-ISA test uses the original translation candidate, actual RV and x86
compilers and QEMU with identical seeded/boundary inputs and rejected-input cases.
It skips only if those tools are absent; CI requires their installation.

```bash
"${PHASE233_PYTHON:?}" -m pytest -x -q -rs \
  "${PHASE233_TOOLING:?}/pytools/tests/test_phase233_finite_l1.py" \
  > "${PHASE233_PARENT:?}/focused-l1.log" 2>&1
PHASE233_STATUS=$?
printf 'focused_l1_status=%s\n' "$PHASE233_STATUS"
cat "$PHASE233_PARENT/focused-l1.log"
```

If focused tests pass, run the complete 68-module regression. Proof-module tests
remain compatibility tests, not obligations imposed on runtime L1.

```bash
"${PHASE233_PYTHON:?}" - <<'PY' > "${PHASE233_PARENT:?}/regression.log" 2>&1
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ['PHASE233_TOOLING'])
workflow = root / '.github/workflows/phase233-finite-execution-l1.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 68 or len(set(paths)) != 68 or not all((root/p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-x', '-q', '-rs', *[str(root/p) for p in paths]]))
PY
PHASE233_STATUS=$?
printf 'regression_status=%s\n' "$PHASE233_STATUS"
tail -n 35 "$PHASE233_PARENT/regression.log"
```

## 3. Existing corpus through the original route

Only after regression succeeds:

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE233_PYTHON:?}" "${PHASE233_CLI:?}" project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "${PHASE233_PARENT:?}/corpus" \
  --profile-output "${PHASE233_PARENT:?}/corpus-profile.json" \
  > "${PHASE233_PARENT:?}/corpus.log" 2>&1
PHASE233_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE233_STATUS"
```

The existing corpus CLI returns 1 when workflow accounting is complete, and 3
when incomplete; it does not return 0 to declare program proof. Read layer
statuses explicitly. L1 may pass while overall L2 remains inconclusive because
the original typed provider is missing or the asm instance was source-excluded.
This revision does not bypass L2 or fabricate asm execution coverage.

## 4. Independent receipt checks

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE233_PYTHON:?}" "${PHASE233_CLI:?}" check \
  --input "${PHASE233_PARENT:?}/corpus/progress.json" \
  --profile-output "${PHASE233_PARENT:?}/check-cached-profile.json" \
  > "${PHASE233_PARENT:?}/check-cached.log" 2>&1
PHASE233_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE233_STATUS"
```

If cached check succeeds:

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE233_PYTHON:?}" "${PHASE233_CLI:?}" check \
  --input "${PHASE233_PARENT:?}/corpus/progress.json" --verification-cache-mib 0 \
  --profile-output "${PHASE233_PARENT:?}/check-no-cache-profile.json" \
  > "${PHASE233_PARENT:?}/check-no-cache.log" 2>&1
PHASE233_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE233_STATUS"
cmp "$PHASE233_PARENT/check-cached.log" "$PHASE233_PARENT/check-no-cache.log"
PHASE233_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE233_STATUS"
```

## 5. Compact result extraction

This reads new results only; no rerun, proof generation or file mutation.
Return the output plus regression/independent-check exit codes. Profile wall
seconds can be compared against Phase232 only for corresponding completed work.

```bash
"${PHASE233_PYTHON:?}" - <<'PY'
import os,json
from pathlib import Path
root=Path(os.environ['PHASE233_PARENT'])
value=json.loads((root/'corpus/progress.json').read_text())
print('contexts:',value['plannedContextCount'],'findings:',value['discoveredFindingCount'])
for row in value['contexts']:
    print('diagnostic stages:',(row.get('diagnostic') or {}).get('completedStages'))
    formal=row.get('formal') or {}
    print('overall evaluation:',formal.get('evaluationStatus'))
    for attempt in (formal.get('originalEvaluation') or {}).get('attempts',[]):
        print('layers:',attempt.get('layers'))
        assessment=attempt.get('obligationAssessment') or {}
        comparison=(assessment.get('claimConsumption') or {}).get('finiteL1') or {}
        print('L1 policy:',assessment.get('policy'),'status:',assessment.get('l1Status'))
        print('L1 reasons:',assessment.get('l1ReasonCodes'))
        print('cases:',comparison.get('plannedCaseCount'),'counterexamples:',comparison.get('counterexamples'))
for name in ('corpus-profile.json','check-cached-profile.json','check-no-cache-profile.json'):
    path=root/name
    if not path.is_file():continue
    profile=json.loads(path.read_text());print(name,'wallSeconds:',profile.get('wallSeconds'))
    for name,timing in sorted(profile.get('timings',{}).items(),key=lambda p:p[1].get('exclusiveSeconds',0),reverse=True)[:8]:
        print('timing:',name,timing)
PY
```
