# Phase226: checked finite L1 execution and strict program-proof boundary

Base: phase225-original-project-corpus, 16164f60c456e6d0ecb6bf572c001399498f4853.

## What changes

The original captured-project L1 adapter now creates l1-execution.json after
running the original observer. The certificate binds the project, both canonical
build receipts, every loader/case execution record and stdout/stderr file, the
current verifier, and ALL declared project cases. Its independent checker
reconstructs commands and comparisons using the original observer. The formal
claim consumer and original evaluation readback consume this certificate.

Per-case validity distinguishes completed comparisons from TIMEOUT,
LOG_BUDGET_EXCEEDED, loader failure and exits outside the declared domain.
A valid counterexample is retained even when a different case is unavailable.
Unavailable or truncated execution alone cannot establish a counterexample.
A subset diagnostic cannot stand in for the complete formal L1 case set.

The new finiteComparison is a complete result ONLY for the declared finite
process-output/exit comparison. It is NOT full program equivalence, internal
object/ABI correctness, canonical-instance execution coverage or L3 intent.
It records this limitation in machine-readable fields. Formal L1 retains the
existing seven obligations and remains inconclusive until actual proof
producers discharge them. No translation, L0/L2/L3 policy or original program
acceptance flag is relaxed.

## Still missing for complete program L1

This change does not implement the seven complete program-proof backends.
Do not report this branch as complete L1 semantic proof support.

- Three-context semantic refinement: a checked context relation and a declared
  compiler trust boundary, beyond successful builds.
- Complete machine calls/exits: full applicable ABI and exceptional transfers,
  beyond normal integer-register/frame lemmas.
- Code-bound object legality: bounds, initialization, lifetime, permissions,
  aliasing and effects, beyond access ranges.
- Actual call selection/effects: dynamic/indirect target binding and callee
  effect contracts, beyond static symbol/dependency inventory.
- Cross-ISA input domain: internal typed value/object correspondence, beyond
  identical recorded command arguments.
- Natural-run image binding: guest/native runtime mapping events tied to
  artifacts, beyond loader-list output or build-time ELF analysis.
- Output/effects/termination relation over the claimed domain, beyond finite
  retained stdout/stderr/exit observations.

Each producer must have its own independently checkable semantics and attach
scope-matched evidence to the existing consumption graph. Supplying a pass
Boolean, trusting a certificate's advertised conclusion, or changing the
strict rule list is not a valid implementation of these backends.

## Verification

Keep historical outputs. Use a fresh worktree and output directory. The shell
commands assume the checked Phase225 variables still exist. The recorded PATH
is applied only to child processes, preserving the earlier context guard.

1. Fetch and prepare:

```bash
git -C "${REPO:?}" fetch origin phase226-checked-l1-execution
PHASE226_TOOLING=$(mktemp -d "${PREP_ROOT:?}/tooling-phase226-XXXXXX") && export PHASE226_TOOLING
rmdir "${PHASE226_TOOLING:?}"
git -C "${REPO:?}" worktree add --detach "${PHASE226_TOOLING:?}" origin/phase226-checked-l1-execution
git -C "${PHASE226_TOOLING:?}" rev-parse HEAD
PHASE226_PARENT=$(mktemp -d "${PHASE225_PARENT:?}/phase226-XXXXXX") && export PHASE226_PARENT
export PYTHONPATH="${PHASE226_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE226_CLI="${PHASE226_TOOLING:?}/experiment/automate_native_project.py"
```

Stop if a preparation command fails. Do not continue with unset variables.

2. Run the exact regression selection from the workflow:

```bash
python3 - <<'PY' > "${PHASE226_PARENT:?}/regression.log" 2>&1
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ["PHASE226_TOOLING"])
workflow = root / ".github/workflows/phase226-l1-execution.yml"
paths = re.findall(r"^          (pytools/tests/\S+\.py)$", workflow.read_text(), re.M)
if not paths or len(paths) != len(set(paths)) or not all((root/p).is_file() for p in paths):
    raise SystemExit("Regression selection invalid")
raise SystemExit(subprocess.call([sys.executable, "-m", "pytest", "-x", "-q", "-rs",
                                 *[str(root/p) for p in paths]]))
PY
PHASE226_STATUS=$?
printf 'regression_status=%s\n' "$PHASE226_STATUS"
tail -n 30 "${PHASE226_PARENT:?}/regression.log"
```

3. Replay the SAME project corpus through the existing route:

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE226_CLI:?}" project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "${PHASE226_PARENT:?}/corpus" \
  --profile-output "${PHASE226_PARENT:?}/corpus-profile.json" \
  > "${PHASE226_PARENT:?}/corpus.log" 2>&1
PHASE226_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE226_STATUS"
```

Exit 1 is a terminal accounted corpus result, including inconclusive formal
proof. It is not a successful full semantic proof.

4. Independently check the NEW output in both cache modes:

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE226_CLI:?}" check \
  --input "${PHASE226_PARENT:?}/corpus/progress.json" \
  --profile-output "${PHASE226_PARENT:?}/check-cached-profile.json" \
  > "${PHASE226_PARENT:?}/check-cached.log" 2>&1
PHASE226_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE226_STATUS"
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE226_CLI:?}" check \
  --input "${PHASE226_PARENT:?}/corpus/progress.json" \
  --verification-cache-mib 0 \
  --profile-output "${PHASE226_PARENT:?}/check-no-cache-profile.json" \
  > "${PHASE226_PARENT:?}/check-no-cache.log" 2>&1
PHASE226_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE226_STATUS"
cmp "${PHASE226_PARENT:?}/check-cached.log" "${PHASE226_PARENT:?}/check-no-cache.log"
PHASE226_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE226_STATUS"
```

All three check statuses should be 0. A matching pair of failed checks is not
success.

5. Extract the new finite L1 result and the unchanged strict proof gaps:

```bash
python3 - <<'PY'
import json, os
from pathlib import Path
root = Path(os.environ["PHASE226_PARENT"]) / "corpus"
count = 0
for path in sorted(root.rglob("l1-execution.json")):
    count += 1
    value = json.loads(path.read_text())
    print("L1_RECEIPT:", path)
    print("FINITE:", json.dumps(value["finiteComparison"], ensure_ascii=False))
    assessment = path.parent / "obligation-assessment.json"
    if assessment.is_file():
        a = json.loads(assessment.read_text())
        print("STRICT_L1:", a["l1Status"], a["l1ReasonCodes"])
print("L1_RECEIPT_COUNT:", count)
PY
```

For the existing GMP configuration, complete agreeing runs should produce
finiteComparison.status=verified and allDeclaredCasesCompared=true. Strict L1
is still expected to be inconclusive with the seven missing proof facts.
L2 source exclusion and missing L3 intent are not fixed by this branch.

Please supply the commit SHA, regression result, corpus/check exit statuses and
step 5 output. No repeated library/object Base64 exports are needed.
