# Phase235 compiler-interface L2

The default captured-project campaign evaluates the compiler and surrounding
C interface of materialized candidates. L2 consumes the shell portion of the
original translation proof and checks its bindings to the approved source
slice, actual target replacement, candidate tree edit, and translation
instance. The layer uses the existing source and target build prerequisites.
It needs no dynamic instance visit, finite API domain, operand driver, or
QEMU process of its own. Existing explicit typed runtime requests retain
their original policies for separate experiments. The shared evaluator also
accepts the `compiler-interface` L2 descriptor.

The result covers the operand interface, compiler-visible effects, and the C
continuation where applicable. Phase 6 and its approved renderer establish the
source/target interface relations. The L2 check consumes that evidence for the
exact candidate. L1 continues to compare the same declared finite executions.
A missing interface proof remains inconclusive. A candidate absent from the
current translation has no applicable candidate interface. Source coverage
retains its own existing disposition.

## 1. Set up a fresh worktree

Use the same environment and Phase225 manifest as Phase233 or Phase234.

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
export PHASE235_PYTHON="${PHASE234_PYTHON:-$(python3 -c 'import sys; print(sys.executable)')}"
test -x "$PHASE235_PYTHON"
test -s "${PHASE225_PARENT:?restore the Phase225 directory}/manifest.json"
test -n "${PHASE225_RECORDED_PATH:?restore the recorded PATH}"
git -C "$REPO" fetch origin phase235-compiler-interface-l2
PHASE235_TOOLING=$(mktemp -d "$REPO/experiment/results/tooling-phase235-XXXXXX")
export PHASE235_TOOLING
git -C "$REPO" worktree add --detach "$PHASE235_TOOLING" origin/phase235-compiler-interface-l2
git -C "$PHASE235_TOOLING" rev-parse HEAD
PHASE235_PARENT=$(mktemp -d "$REPO/experiment/results/phase235-XXXXXX")
export PHASE235_PARENT
export PYTHONPATH="$PHASE235_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
printf 'PHASE235_PARENT=%s\n' "$PHASE235_PARENT"
```

## 2. Run the interface and L1 regressions

```bash
"$PHASE235_PYTHON" -m pytest -q -rs \
  "$PHASE235_TOOLING/pytools/tests/test_phase235_compiler_interface_l2.py" \
  "$PHASE235_TOOLING/pytools/tests/test_native_original_evaluation.py::test_real_translation_approval_drives_compiler_interface_l2" \
  "$PHASE235_TOOLING/pytools/tests/test_native_project_evaluation.py" \
  "$PHASE235_TOOLING/pytools/tests/test_phase233_finite_l1.py"
```

The interface cases cover bound evidence, insufficient proof, an edited
early-clobber constraint, an explicit shell conflict, readback after candidate
mutation, and absence of a candidate. The mulhu integration test uses an
actual translation proof and renderer with fixture compiler ingestion and build
providers. The GMP run in the next step tests the real project toolchain.

## 3. Run the same GMP corpus once and read its evidence

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "$PHASE235_PYTHON" \
  "$PHASE235_TOOLING/experiment/automate_native_project.py" project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "$PHASE235_PARENT/corpus" \
  --profile-output "$PHASE235_PARENT/corpus-profile.json" \
  > "$PHASE235_PARENT/corpus.log" 2>&1
PHASE235_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE235_STATUS"
```

```bash
"$PHASE235_PYTHON" - <<'PY'
import json
import os
from pathlib import Path

root = Path(os.environ["PHASE235_PARENT"])
result = json.loads((root / "corpus/progress.json").read_text())
print("contexts", result["plannedContextCount"], "findings", result["discoveredFindingCount"])
for row in result["contexts"]:
    formal = row.get("formal") or {}
    print("context", row["contextId"], "overall", formal.get("evaluationStatus"))
    print("applicability", row.get("applicability"))
    for attempt in (formal.get("originalEvaluation") or {}).get("attempts", []):
        print("layers", attempt["layers"])
        assessment = attempt.get("obligationAssessment") or {}
        finite = (assessment.get("claimConsumption") or {}).get("finiteL1") or {}
        print("L1", assessment.get("policy"), finite.get("plannedCaseCount"), finite.get("counterexamples"))
        print("L2", json.dumps(attempt.get("compilerInterface"), ensure_ascii=False))
    print("scope", (formal.get("scopedL2Acquisition") or {}).get("facts"))
PY
```

For the unchanged manifest, compare one context, one finding, and two finite
L1 cases with Phase233. Interpret L2 by its own status and reasons. A verified
interface for a source-excluded runtime instance asserts the translation
interface only. The exclusion still belongs to the execution coverage report.
A command exit code of 1 can mean corpus accounting is complete, including
inconclusive attempts. The JSON read above does not replay the experiment.
