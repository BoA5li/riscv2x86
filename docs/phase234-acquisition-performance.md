# Phase234: avoid repeated acquisition audits

Branch: `phase234-acquisition-performance`.
Base: Phase233 `280ccf91683e384b176135efdcf1727a9c71b34e`.

## Scope and changes

This is a performance revision, not a change to translation or layer acceptance.
L1 remains finite execution consistency. L0, L2 and L3 policies, original driver
inputs, case count, output/status comparisons and failure handling are unchanged.
No additional translation path, test-specific rule or automatic random-input
recipe is introduced.

The previous measured GMP run took 2907.79 s for acquisition, plus 408.34 s and
1783.20 s for the two independent readback audits. Those audits were development
checks of verifier/cache behavior, not additional L1 input cases. They are no
longer part of the routine experiment below. Their removal saves that additional
work; the acquisition speedup must be measured on a new run, not inferred from
those historical audit times.

- Campaign, diagnostic, project-corpus and API-corpus producers hand off the exact
  checkpoint just published and check its direct artifact references. They no
  longer recursively replay the entire history simply to return their own result.
  Stage producers retain their checks before publication. Full resume validation
  and explicit independent `check` remain available.
- Redundant immediate original-route/request checks following already checked
  publication are removed. New stages still consume and check their prerequisites.
- The audited native-input receipt leaf is reused only inside one read-only input
  snapshot. Its key includes the complete receipt, process environment and cwd.
  Its byte dependencies are captured and freshly checked at snapshot exit. No
  reuse crosses an external command or an independent check; failures are never
  stored. Mutable outer results are isolated between consumers. Cache budget zero
  disables this reuse.
- Compiler-bound AST construction is a pure content-keyed result. Selected owning
  function paths are resolved directly instead of scanning the entire AST each
  time. Binding reads use the existing bounded byte snapshot.

This deliberately does not turn whole verifier results into long-lived approvals,
remove required stage checks or trust filesystem timestamps as content identity.
Remaining repeated prerequisite checks at different command boundaries can still
cost time, and are visible in the profile. Further changes should follow the new
profile, without weakening execution comparisons or artifact joins.

## Local implementation checks

The 69-module selection contains 872 tests. Coverage completed in two segments:
the first run passed 644 tests and skipped one before reaching an old assertion
that required the now-removed final API history replay. That assertion now checks
zero implicit replay and a complete explicit audit with identical results. The
remaining 26 modules, including the updated test, passed 238 tests with two skips.
After accounting for overlap, all 869 available tests passed; three real RV/QEMU
tests require absent local cross tools. The nine performance/handoff tests also
passed together. Focused tests under Z3 4.13 passed 14 with one cross-tool skip
before the two additional CLI opt-in tests were added; those two passed in the
final nine-test run. CI installs the cross tools separately.

No fresh GMP end-to-end speedup or guest execution is claimed from these host
checks. The controlled tests establish that repeated audited input evaluation
runs once per snapshot, a new boundary recomputes, cache-off recomputes, changed
bytes/receipts reject, mutable consumers are isolated, and explicit auditing and
resume still validate published results.

## 1. New worktree and result directory

Restore the existing Phase225 manifest and recorded PATH first. This setup avoids
PREP_ROOT and creates a short new result directory; do not overwrite old receipts.

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
export PHASE234_PYTHON="${PHASE233_PYTHON:-$(python3 -c 'import sys; print(sys.executable)')}"
test -x "$PHASE234_PYTHON"
test -s "${PHASE225_PARENT:?restore Phase225 directory}/manifest.json"
test -n "${PHASE225_RECORDED_PATH:?restore recorded PATH}"
git -C "$REPO" fetch origin phase234-acquisition-performance
PHASE234_TOOLING=$(mktemp -d "$REPO/experiment/results/tooling-phase234-XXXXXX") && export PHASE234_TOOLING
git -C "$REPO" worktree add --detach "$PHASE234_TOOLING" origin/phase234-acquisition-performance
git -C "$PHASE234_TOOLING" rev-parse HEAD
PHASE234_PARENT=$(mktemp -d "$REPO/experiment/results/phase234-XXXXXX") && export PHASE234_PARENT
export PYTHONPATH="$PHASE234_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE234_CLI="$PHASE234_TOOLING/experiment/automate_native_project.py"
printf 'PHASE234_PARENT=%s\n' "$PHASE234_PARENT"
```

## 2. Focused and complete regression

Run these once for the new code/environment, not once for every seed or batch.

```bash
"${PHASE234_PYTHON:?}" -m pytest -x -q -rs \
  "${PHASE234_TOOLING:?}/pytools/tests/test_phase234_acquisition_performance.py" \
  "${PHASE234_TOOLING:?}/pytools/tests/test_phase233_finite_l1.py" \
  > "${PHASE234_PARENT:?}/focused.log" 2>&1
PHASE234_STATUS=$?
printf 'focused_status=%s\n' "$PHASE234_STATUS"
cat "$PHASE234_PARENT/focused.log"
```

Continue only after focused tests succeed. The 69-module set includes the original
compatibility tests; proof-module tests do not impose new obligations on L1.

```bash
"${PHASE234_PYTHON:?}" - <<'PY' > "${PHASE234_PARENT:?}/regression.log" 2>&1
import os,re,subprocess,sys
from pathlib import Path
root=Path(os.environ['PHASE234_TOOLING'])
workflow=root/'.github/workflows/phase234-acquisition-performance.yml'
paths=re.findall(r'^          (pytools/tests/\S+\.py)$',workflow.read_text(),re.M)
if len(paths)!=69 or len(set(paths))!=69 or not all((root/p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable,'-m','pytest','-x','-q','-rs',*[str(root/p) for p in paths]]))
PY
PHASE234_STATUS=$?
printf 'regression_status=%s\n' "$PHASE234_STATUS"
tail -n 35 "$PHASE234_PARENT/regression.log"
```

## 3. Routine corpus experiment

After regression succeeds, run acquisition once. Do not add standalone cached or
uncached `check` commands to the routine experiment.

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE234_PYTHON:?}" "${PHASE234_CLI:?}" project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "${PHASE234_PARENT:?}/corpus" \
  --profile-output "${PHASE234_PARENT:?}/corpus-profile.json" \
  > "${PHASE234_PARENT:?}/corpus.log" 2>&1
PHASE234_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE234_STATUS"
```

As before, corpus status 1 means workflow accounting is complete, 3 incomplete;
it is not an L1 verdict. Inspect layer statuses. With unchanged inputs expect the
same context, finding and case counts, L0/L1 results and outstanding L2 result as
Phase233. Source-excluded asm coverage remains distinct from passing program cases.

## 4. Compact extraction, no replay

Return this output, the focused/regression exit codes and the corpus exit code.
This script only reads JSON and does not rerun verification or programs.

```bash
"${PHASE234_PYTHON:?}" - <<'PY'
import json,os
from pathlib import Path
root=Path(os.environ['PHASE234_PARENT'])
v=json.loads((root/'corpus/progress.json').read_text())
print('contexts:',v['plannedContextCount'],'findings:',v['discoveredFindingCount'])
print('workflowAccounted:',v['workflowAccounted'],'statusCounts:',v['statusCounts'])
for row in v['contexts']:
    print('diagnostic stages:',(row.get('diagnostic') or {}).get('completedStages'))
    formal=row.get('formal') or {}
    print('overall evaluation:',formal.get('evaluationStatus'))
    for attempt in (formal.get('originalEvaluation') or {}).get('attempts',[]):
        print('layers:',attempt.get('layers'),'unexecuted:',attempt.get('unexecutedRequiredLevels'))
        assessment=attempt.get('obligationAssessment') or {}
        finite=(assessment.get('claimConsumption') or {}).get('finiteL1') or {}
        print('L1 policy:',assessment.get('policy'),'status:',assessment.get('l1Status'))
        print('L1 reasons:',assessment.get('l1ReasonCodes'))
        print('cases:',finite.get('plannedCaseCount'),'counterexamples:',finite.get('counterexamples'))
p=json.loads((root/'corpus-profile.json').read_text())
print('wallSeconds:',p.get('wallSeconds'))
print('inputNodeReuse:',json.dumps(p.get('inputNodeReuse'),ensure_ascii=False))
print('memoization:',json.dumps(p.get('memoization'),ensure_ascii=False))
for name,timing in sorted(p.get('timings',{}).items(),key=lambda r:r[1].get('exclusiveSeconds',0),reverse=True)[:15]:
    print('TIMING:',name,timing)
for name,timing in p.get('timings',{}).items():
    if timing.get('failedCalls',0):print('FAILED_TIMING:',name,timing)
PY
```

Compare acquisition wall time, check call counts, actual stages and case counts
against the corresponding completed Phase233 run. Do not compare a failed or
partial run with a complete run as a performance improvement. The historical
Phase233 independent audit times are outside the acquisition baseline.

## Optional developer diagnostics

The explicit `check --input .../corpus/progress.json` command is retained for
historical/tampered-result investigations. `project-corpus --audit-results` opts
into one complete post-acquisition audit. Neither is required for ordinary L1
result acquisition. Cache-off whole-corpus audit is likewise a developer
regression diagnostic, not a mandatory per-corpus or per-seed experiment step.
