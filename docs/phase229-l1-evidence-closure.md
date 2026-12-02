# Phase229: L1 entry domains and consistent evidence readback

Base: `phase228-l1-memory-and-derivation-reuse`, `fe293972d5d34c7525c2d7a135e5b893b5edad40`.
Branch: `phase229-l1-evidence-closure`.

This revision uses the original translator, compiler witnesses, SLEIGH/P-code
relation, project evaluator and independent evidence checker. No alternative
translation route or GMP symbol-specific proof rule is introduced.

## Delivered behavior and limits

* Machine declaration observations bind to every equal target representation by
  content identity. The previous implementation depended on Python aliases lost
  by cache serialization. Cached and uncached post-binding facts now agree;
  independent rederivation equality remains mandatory.
* Read-only checker trees capture the complete verifier package before and after
  the outer check. Nested checks share this source identity, with live module
  origin checks. Added, removed or changed source files reject at the boundary.
  External acquisition commands are forbidden inside this boundary. Artifact
  reads, hashes and validation remain live; approval and file validity are not
  cached. A just-checked L1 execution receipt is consumed in the same check with
  receipt equality and execution artifact revalidation, avoiding a second full
  project/build/AST traversal.
* Typed entry contracts v2 support mathematical integer predicates, bounded
  symbolic object sizes/offsets, initialization ranges and observable/scratch
  distinctions. The declared input domain must imply every resource/bounds
  restriction; it is never silently narrowed to fit the implementation. Empty
  domains, unknown solver answers, uninitialized reads, unresolved transfers or
  remaining feasible loop paths cannot produce proof.
* Existing validated API cases automatically supply typed L1 entry domains in
  the original API assessment route. Scalar values and object bytes come from
  those cases; compiler binding and original assumption artifacts are checked.
  This produces **finite declared-case function theorems**, not an all-input GMP
  theorem. Caller lifetime/placement assumptions remain explicit. Explicit
  function contracts retain priority. A capability inventory reports loops,
  calls and memory requirements together even when another prerequisite blocks.

General inductive loop proofs, arbitrary callee-effect composition, complete
relocation/refinement attribution, caller allocation/lifetime discharge and
actual runtime image event proofs are NOT supplied by this revision. The seven
strict program obligations are unchanged. The configured source-excluded asm
instance still cannot gain runtime L2 coverage; absent seed intent still does
not grant L3. An inconclusive result with these reasons is not a successful full
GMP proof. Final byte equality covers single-threaded architectural states, not
concurrency, volatile/atomic traces, timing or microarchitectural intent.

## 1. Set up

Run each block separately in the same shell; stop on failure. Retain old output.

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
export PREP_ROOT="$REPO/experiment/results/gmp-linux-prepare-Q0FqGS"
test -d "${PREP_ROOT:?}" && test -s "${PHASE225_PARENT:?}/manifest.json" && test -s "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json"
```

```bash
git -C "${REPO:?}" fetch origin phase229-l1-evidence-closure
```

```bash
PHASE229_TOOLING=$(mktemp -d "${PREP_ROOT:?}/tooling-phase229-XXXXXX") && export PHASE229_TOOLING
git -C "${REPO:?}" worktree add --detach "${PHASE229_TOOLING:?}" origin/phase229-l1-evidence-closure
git -C "${PHASE229_TOOLING:?}" rev-parse HEAD
```

```bash
PHASE229_PARENT=$(mktemp -d "${PHASE228_PARENT:?}/phase229-XXXXXX") && export PHASE229_PARENT
export PYTHONPATH="${PHASE229_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE229_CLI="${PHASE229_TOOLING:?}/experiment/automate_native_project.py"
printf 'PHASE229_PARENT=%s\n' "$PHASE229_PARENT"
```

Keep the previously checked `PHASE225_PYTHON` and `PHASE225_RECORDED_PATH`.
Do not replace them with an unchecked current shell environment.

## 2. Regression

```bash
"${PHASE225_PYTHON:?}" - <<'PY' > "${PHASE229_PARENT:?}/regression.log" 2>&1
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ['PHASE229_TOOLING'])
workflow = root / '.github/workflows/phase229-l1-evidence-closure.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 63 or len(set(paths)) != 63 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-x', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
PHASE229_STATUS=$?
printf 'regression_status=%s\n' "$PHASE229_STATUS"
tail -n 15 "${PHASE229_PARENT:?}/regression.log"
```

Require exit 0. Inspect skips: the real RV64/x86 compiler test must be run in an
environment with both compilers; CI has a separate cross-compiler job.

## 3. Quick post-binding cache consistency probe

Run this BEFORE the expensive corpus experiment. It reads historical retained
bytes with the original machine analyzer; it grants no current program proof.
The function option selects the experimental subject, not a hardcoded analyzer
strategy. Both sides are independently derived in cached and zero-cache sessions.

```bash
"${PHASE225_PYTHON:?}" "${PHASE229_TOOLING:?}/experiment/check_l1_machine_cache.py" --manifest "${PHASE216_PARENT:?}/proof-analysis-inputs/manifest.json" --function __gmpn_sec_powm --output "${PHASE229_PARENT:?}/cache-probe" > "${PHASE229_PARENT:?}/cache-probe.log" 2>&1
PHASE229_STATUS=$?
printf 'cache_probe_status=%s\n' "$PHASE229_STATUS"
cat "${PHASE229_PARENT:?}/cache-probe.log"
```

Require exit 0 and `cacheResultsMatch: true`. If it fails, provide failure.json
and the two profiles; do not spend another full corpus run first.

## 4. New current corpus acquisition

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE229_CLI:?}" project-corpus --manifest "${PHASE225_PARENT:?}/manifest.json" --output "${PHASE229_PARENT:?}/corpus" --profile-output "${PHASE229_PARENT:?}/corpus-profile.json" > "${PHASE229_PARENT:?}/corpus.log" 2>&1
PHASE229_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE229_STATUS"
tail -n 2 "${PHASE229_PARENT:?}/corpus.log"
```

The original command returns 1 for an accounted workflow, 3 when not accounted,
and 2 for an exception. Status 1 does not establish semantic acceptance. The
existing manifest contains one configured seed, not the entire GMP corpus.
New verifier sources require fresh acquisition; old proof receipts are not
rewritten or treated as authority for the new checker.

## 5. Independent readback

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE229_CLI:?}" check --input "${PHASE229_PARENT:?}/corpus/progress.json" --profile-output "${PHASE229_PARENT:?}/check-cached-profile.json" > "${PHASE229_PARENT:?}/check-cached.log" 2>&1
PHASE229_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE229_STATUS"
```

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE229_CLI:?}" check --input "${PHASE229_PARENT:?}/corpus/progress.json" --verification-cache-mib 0 --profile-output "${PHASE229_PARENT:?}/check-no-cache-profile.json" > "${PHASE229_PARENT:?}/check-no-cache.log" 2>&1
PHASE229_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE229_STATUS"
```

```bash
cmp "${PHASE229_PARENT:?}/check-cached.log" "${PHASE229_PARENT:?}/check-no-cache.log"
PHASE229_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE229_STATUS"
```

Require both check statuses and comparison status 0. Matching error logs do not
count as success. Compare completed runs only: an early failure is not a speedup.
Supply regression.log, cache-probe/summary.json, corpus/progress.json, both check
logs and three profiles. Inspect current assessment/result.json and retained
function-proof capabilityRequirements/caseResults to distinguish missing
algorithms, failed preconditions and actual counterexamples. No amount of cache
hits proves semantic correctness.
