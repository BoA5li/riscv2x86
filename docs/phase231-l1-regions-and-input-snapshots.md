# Phase 231: L1 regions, static link correspondence and repeated input reads

Base: `phase230-l1-query-efficiency`, `7ecd05c33eaf07e5504d55258c35707be1caa4c7`.
Branch: `phase231-l1-region-and-evidence-dag`.

## Changes and limits

The original project producer, original translation route and existing SLEIGH/Z3
function prover remain the only translation/evaluation route.

1. Native API domain v2 regions now become object entry contract v3 regions.
   Output bytes are compared; preserved bytes must equal their initial values on
   EACH side; scratch bytes need not have equal final values. Bounds, permissions,
   initialization on every actual read, allocation separation and region coverage
   still apply. Different regions may belong to the same allocation. Legacy v1/v2
   contracts retain their previous all-observable-object behavior.
2. Object origin no longer rejects every relocation. The checker compares all
   unrelocated bits and validates supported relocation fields and their target
   identities. Supported forms are AMD64 PC32/PLT32 and RV64 branch/jump,
   CALL/CALL_PLT (including licensed JAL/C.J relaxation), paired PCREL HI20/LO12.
   Read-only mergeable byte strings are checked as complete referenced units.
   Unknown relocation types, other relaxations, layout changes and unresolved
   referents remain explicit unsupported capabilities. Static PLT identity does
   NOT prove runtime binding or callee effects. The linker rules follow the
   [RISC-V ELF ABI](https://riscv-non-isa.github.io/riscv-elf-psabi-doc/) and AMD64
   System V relocation equations.
3. A single read-only checker owns bounded immutable input bytes. First reads
   capture actual bytes, digest and resolved path. Nested reads use these same
   bytes; exit freshly rechecks every captured file and path. Each independent
   public check creates a fresh boundary. External commands remain prohibited.
   Zero-cache mode retains no input bytes. This avoids repeated physical reads,
   path resolution and hashing inside the same check. It does not cache receipt
   approvals, omit rederivation, or substitute modification timestamps for hashes.
   Byte retention is bounded by both 64 MiB and the configured verification cache
   budget. Source-tree checks remain fresh at both ends.

**Not a complete GMP program theorem.** Direct/indirect callee semantic composition,
inductive loop invariants, actual caller object/lifetime discharge, natural-run
image evidence and whole-program claim composition remain separate obligations.
The function interpreter still rejects unsupported calls and budget-exhausted
loops. Region and relocation certificates cannot discharge these obligations.
An `inconclusive` result must not be reported as a counterexample or acceptance.

No fresh GMP run is available in the implementation environment. Existing library
bytes have verified matching historical/current digests, but the current retained
object files and the user's full build environment are not locally available.
The supplied GMP API contract therefore still needs the following live experiment.

## Recorded implementation checks

The initial 67-module local regression passed **847 tests, 1 skipped** in
523.58 s (Python 3.12 / Z3 4.16). After checking x86 displacement fields before
trailing immediates, the affected origin/region/input/query tests also passed
under Z3 4.13: **44 passed, 1 skipped** in 32.38 s. The skipped case requires a
real RV cross-compiler. CI results for the final commit must be checked separately.

A local repeated-input benchmark used the actual 553,888-byte retained target
library, 1,000 identical snapshots and digest equality checks. Physical reads
were 1,000 versus 2 (including the new exit recheck), and measured times were
0.426 s versus 0.020 s. This is an IO microbenchmark, not an end-to-end GMP
performance claim or a substitute for a complete cache-off comparison.

## 1. Setup

Run in the same shell containing the restored Phase225 manifest and recorded PATH.
The worktree/results roots below are explicit and do not depend on PREP_ROOT.
If a required variable is absent, restore its existing path before continuing.
Use a NEW result folder; do not reuse or overwrite old receipts.

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
test -d "${REPO:?}/.git" || test -f "${REPO:?}/.git"
test -s "${PHASE225_PARENT:?restore Phase225 results path}/manifest.json"
test -x "${PHASE225_PYTHON:?restore interpreter path}"
test -n "${PHASE225_RECORDED_PATH:?restore the recorded PATH}"
git -C "$REPO" fetch origin phase231-l1-region-and-evidence-dag
PHASE231_TOOLING=$(mktemp -d "$REPO/experiment/results/tooling-phase231-XXXXXX") && export PHASE231_TOOLING
git -C "$REPO" worktree add --detach "$PHASE231_TOOLING" origin/phase231-l1-region-and-evidence-dag
git -C "$PHASE231_TOOLING" rev-parse HEAD
PHASE231_PARENT=$(mktemp -d "$REPO/experiment/results/phase231-XXXXXX") && export PHASE231_PARENT
export PYTHONPATH="$PHASE231_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE231_CLI="$PHASE231_TOOLING/experiment/automate_native_project.py"
printf 'PHASE231_PARENT=%s\n' "$PHASE231_PARENT"
```

## 2. Regression gate

67 unique modules, including positive and negative region, input mutation and
relocation tests. The real RV linker test skips when the cross-compiler is absent;
CI's cross-ISA job requires that compiler. A skipped cross-compiler test must not
be described as a real RV build passing.

```bash
"${PHASE225_PYTHON:?}" - <<'PY' > "${PHASE231_PARENT:?}/regression.log" 2>&1
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ['PHASE231_TOOLING'])
workflow = root / '.github/workflows/phase231-l1-regions-and-input-snapshots.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 67 or len(set(paths)) != 67 or not all((root/p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-x', '-q', '-rs', *[str(root/p) for p in paths]]))
PY
PHASE231_STATUS=$?
printf 'regression_status=%s\n' "$PHASE231_STATUS"
tail -n 30 "$PHASE231_PARENT/regression.log"
```

Stop the experiment if regression fails. Collect the failure first.

## 3. Fresh complete original corpus workflow

Uses the same existing manifest and declaration-bound translation flow. It does
not enlarge the seed selection. Inspect task counts in the new progress file.
A workflow exit 1 may represent inconclusive assessment: inspect the recorded
stage/status/reasons rather than treating every nonzero status as a crash.

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE231_CLI:?}" project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "${PHASE231_PARENT:?}/corpus" \
  --profile-output "${PHASE231_PARENT:?}/corpus-profile.json" \
  > "${PHASE231_PARENT:?}/corpus.log" 2>&1
PHASE231_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE231_STATUS"
tail -n 5 "$PHASE231_PARENT/corpus.log"
```

## 4. Independent integrity checks

These rederive existing evidence; they do not run a second corpus experiment.
Cache-on/off output equality is an integrity check, not semantic approval.
Run the cached check first. If it fails, inspect that error before spending time
on the zero-cache run. Do not compare a failed partial run's time with a complete run.

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE231_CLI:?}" check \
  --input "${PHASE231_PARENT:?}/corpus/progress.json" \
  --profile-output "${PHASE231_PARENT:?}/check-cached-profile.json" \
  > "${PHASE231_PARENT:?}/check-cached.log" 2>&1
PHASE231_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE231_STATUS"
```

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE231_CLI:?}" check \
  --input "${PHASE231_PARENT:?}/corpus/progress.json" --verification-cache-mib 0 \
  --profile-output "${PHASE231_PARENT:?}/check-no-cache-profile.json" \
  > "${PHASE231_PARENT:?}/check-no-cache.log" 2>&1
PHASE231_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE231_STATUS"
cmp "$PHASE231_PARENT/check-cached.log" "$PHASE231_PARENT/check-no-cache.log"
PHASE231_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE231_STATUS"
```

## Evidence to return

Return the commit SHA; regression summary including skips; corpus/check exit
statuses; `corpus.log` and any failed check log; top 12 exclusive timings and
memoization/byte-reuse counts from the profiles. Compare against Phase230 only
when manifest, statuses, task counts and completed work are equivalent.

For the API assessment return `evaluationStatus`, `reasonCodes`, layers and
unexecuted levels. From `obligationAssessment.claimConsumption.functionRefinement`
return each function's reasons, `objectOrigins` correspondence relocation checks,
`entryDomainSource`, proof status, and nested case results. Report unsupported
relocation types exactly. The expected advance is a checked origin certificate
where supported, and correct v3 API region projection; calls/loop/global evidence
may still prevent a program L1 result. Do not infer stage completion from file
existence or cache equality.
