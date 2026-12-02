# Phase230: L1 query efficiency and compatible proof encoding

Base: `phase229-l1-evidence-closure`, `f6954aec22c5910898a4d88b8f4503814d06fd2d`.
Branch: `phase230-l1-query-efficiency`.

## Changes and proof scope

The original L1 producer, SLEIGH interpreter, typed API contract acquisition,
program assessment and independent readback all use the same revised solver
path. No alternate translator or test-name/symbol-specific proof is introduced.

* One proof owns an exact-condition SAT decision table shared by source,
  target and final relation checks. Only confirmed SAT/UNSAT is reused; unknown
  is never cached. The table is bounded, discarded after the proof and never
  stores artifact validity, function approval or observations. A fresh proof
  and every independent readback use a fresh table. `--verification-cache-mib 0`
  disables the existing derivation cache; it does not disable this local solver
  algorithm, and no decisions cross the independent-check boundary.
* Simple typed argument/constant comparisons lower to exactly equivalent signed
  or unsigned bitvector constraints, including out-of-range constants. General
  mathematical addition/multiplication remains Int arithmetic, not modular
  machine arithmetic. Constant object extents use exact unsigned range checks,
  with too-wide accesses rejected before subtraction. Symbolic extents retain
  their mathematical constraints and existing bound proofs.
* The original 2-second query and 10-second proof budgets remain. Deadline
  checks also precede a reused answer. Unknown remains inconclusive and carries
  reasonUnknown, phase and condition identity. Solver checks and reuse counts
  are timed separately in the normal profile; nondeterministic elapsed times
  are not added to semantic receipt identities.
* CI covers Python3.10/Z3 4.13.0 and Python3.12/Z3 4.16.0, plus actual original
  RV64/x86 generated candidate proofs at O0/O2/O3. Counterexamples, illegal
  accesses, empty domains and unresolved obligations still cannot verify.

This repairs the reproduced solver workflow bottleneck. It does not supply
arbitrary GMP loop invariants/callee summaries, full relocation refinement,
caller lifetime discharge or runtime-image event proofs. Existing strict program
obligations, source-instance exclusion and missing L3 intent remain explicit.
Finite-case function proofs never become universal whole-program acceptance.

## 1. Set up

Run each block separately in the same shell; stop on failure. Retain old output.

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
export PREP_ROOT="$REPO/experiment/results/gmp-linux-prepare-Q0FqGS"
test -d "${PREP_ROOT:?}" && test -s "${PHASE225_PARENT:?}/manifest.json" && test -s "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json"
```

```bash
git -C "${REPO:?}" fetch origin phase230-l1-query-efficiency
```

```bash
PHASE230_TOOLING=$(mktemp -d "${PREP_ROOT:?}/tooling-phase230-XXXXXX") && export PHASE230_TOOLING
git -C "${REPO:?}" worktree add --detach "${PHASE230_TOOLING:?}" origin/phase230-l1-query-efficiency
git -C "${PHASE230_TOOLING:?}" rev-parse HEAD
```

```bash
PHASE230_PARENT=$(mktemp -d "${PHASE229_PARENT:?}/phase230-XXXXXX") && export PHASE230_PARENT
export PYTHONPATH="${PHASE230_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE230_CLI="${PHASE230_TOOLING:?}/experiment/automate_native_project.py"
printf 'PHASE230_PARENT=%s\n' "$PHASE230_PARENT"
```

Keep the previously checked `PHASE225_PYTHON` and `PHASE225_RECORDED_PATH`.
Do not replace them with an unchecked current shell environment.

## 2. Regression

```bash
"${PHASE225_PYTHON:?}" - <<'PY' > "${PHASE230_PARENT:?}/regression.log" 2>&1
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ['PHASE230_TOOLING'])
workflow = root / '.github/workflows/phase230-l1-query-efficiency.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 64 or len(set(paths)) != 64 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-x', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
PHASE230_STATUS=$?
printf 'regression_status=%s\n' "$PHASE230_STATUS"
tail -n 15 "${PHASE230_PARENT:?}/regression.log"
```

Require exit 0. Inspect skips: the real RV64/x86 compiler test must be run in an
environment with both compilers; CI has a separate cross-compiler job.

## 3. Quick post-binding cache consistency probe

Run this BEFORE the expensive corpus experiment. It reads historical retained
bytes with the original machine analyzer; it grants no current program proof.
The function option selects the experimental subject, not a hardcoded analyzer
strategy. Both sides are independently derived in cached and zero-cache sessions.

```bash
"${PHASE225_PYTHON:?}" "${PHASE230_TOOLING:?}/experiment/check_l1_machine_cache.py" --manifest "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "${PHASE230_PARENT:?}/cache-probe" > "${PHASE230_PARENT:?}/cache-probe.log" 2>&1
PHASE230_STATUS=$?
printf 'cache_probe_status=%s\n' "$PHASE230_STATUS"
cat "${PHASE230_PARENT:?}/cache-probe.log"
```

Require exit 0 and `cacheResultsMatch: true`. If it fails, provide failure.json
and the two profiles; do not spend another full corpus run first.

## 4. New current corpus acquisition

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE230_CLI:?}" project-corpus --manifest "${PHASE225_PARENT:?}/manifest.json" --output "${PHASE230_PARENT:?}/corpus" --profile-output "${PHASE230_PARENT:?}/corpus-profile.json" > "${PHASE230_PARENT:?}/corpus.log" 2>&1
PHASE230_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE230_STATUS"
tail -n 2 "${PHASE230_PARENT:?}/corpus.log"
```

The original command returns 1 for an accounted workflow, 3 when not accounted,
and 2 for an exception. Status 1 does not establish semantic acceptance. The
existing manifest contains one configured seed, not the entire GMP corpus.
New verifier sources require fresh acquisition; old proof receipts are not
rewritten or treated as authority for the new checker.

## 5. Independent readback

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE230_CLI:?}" check --input "${PHASE230_PARENT:?}/corpus/progress.json" --profile-output "${PHASE230_PARENT:?}/check-cached-profile.json" > "${PHASE230_PARENT:?}/check-cached.log" 2>&1
PHASE230_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE230_STATUS"
```

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE230_CLI:?}" check --input "${PHASE230_PARENT:?}/corpus/progress.json" --verification-cache-mib 0 --profile-output "${PHASE230_PARENT:?}/check-no-cache-profile.json" > "${PHASE230_PARENT:?}/check-no-cache.log" 2>&1
PHASE230_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE230_STATUS"
```

```bash
cmp "${PHASE230_PARENT:?}/check-cached.log" "${PHASE230_PARENT:?}/check-no-cache.log"
PHASE230_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE230_STATUS"
```

Require both check statuses and comparison status 0. Matching error logs do not
count as success. Compare completed runs only: an early failure is not a speedup.
Supply regression.log, cache-probe/summary.json, corpus/progress.json, both check
logs and three profiles. Inspect current assessment/result.json and retained
function-proof capabilityRequirements/caseResults to distinguish missing
algorithms, failed preconditions and actual counterexamples. No amount of cache
hits proves semantic correctness.
