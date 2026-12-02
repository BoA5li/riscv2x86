# Phase232: RISC-V CALL/CALL_PLT regression compatibility

Base: Phase231 commit `63c91253f3bf75339671814bfca0f53b53395699`.
Branch: `phase232-riscv-call-relocation-compat`.

## Failure and fix

The real GNU linker test obtained a correspondence certificate containing
`{16,18,23,24}`, then failed because its assertion required type 19. Type 18
(`R_RISCV_CALL`) and 19 (`R_RISCV_CALL_PLT`) describe the supported AUIPC/JALR
call family. The [RISC-V ABI procedure-call rules](https://riscv-non-isa.github.io/riscv-elf-psabi-doc/#_procedure_calls)
permit both; CALL is deprecated in favor of CALL_PLT, not invalid for retained
older toolchains.

Fix only the regression specification:

- Require PC-relative high/low address relocations 23 and 24, one call relocation
  in {18,19}, and one conditional-branch relocation in {16,44}.
- Keep object/link byte reduction and all production checks unchanged.
- Parameterize synthetic ELF fixtures over both call relocation types, with
  exact boundary-map assertions.
- For both types, reject unlicensed relaxation, changed link registers and
  wrong targets, checking the actual diagnostic rather than any exception.

No production translator, solver, relocation verifier, proof budget or acceptance
condition changes. No GMP-specific branch, symbol or byte pattern is introduced.
This fixes the reported regression gate; it does not complete the remaining
whole-program GMP proof obligations.

## 1. New worktree and results

Use the existing interpreter with installed project dependencies. The result
folder is new and does not overwrite Phase231 diagnostics.

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
test -d "$REPO/experiment/results"
export PHASE232_PYTHON="${PHASE225_PYTHON:-$(python3 -c 'import sys; print(sys.executable)')}"
test -x "$PHASE232_PYTHON"
git -C "$REPO" fetch origin phase232-riscv-call-relocation-compat
PHASE232_TOOLING=$(mktemp -d "$REPO/experiment/results/tooling-phase232-XXXXXX") && export PHASE232_TOOLING
git -C "$REPO" worktree add --detach "$PHASE232_TOOLING" origin/phase232-riscv-call-relocation-compat
git -C "$PHASE232_TOOLING" rev-parse HEAD
PHASE232_PARENT=$(mktemp -d "$REPO/experiment/results/phase232-XXXXXX") && export PHASE232_PARENT
export PYTHONPATH="$PHASE232_TOOLING/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE232_CLI="$PHASE232_TOOLING/experiment/automate_native_project.py"
printf 'PHASE232_PARENT=%s\n' "$PHASE232_PARENT"
```

## 2. Recheck the actual failed test first

This test must PASS on the user's cross-compiler host. A SKIP does not validate
that host's real linker. If it fails, collect its complete traceback and stop
before the full corpus run.

```bash
"${PHASE232_PYTHON:?}" -m pytest -x -q -rs \
  "${PHASE232_TOOLING:?}/pytools/tests/test_phase231_link_correspondence.py::test_actual_rv_linker_relaxes_calls_and_relocates_branches_and_strings" \
  > "${PHASE232_PARENT:?}/real-linker-recheck.log" 2>&1
PHASE232_STATUS=$?
printf 'real_linker_status=%s\n' "$PHASE232_STATUS"
cat "$PHASE232_PARENT/real-linker-recheck.log"
```

## 3. Complete regression gate

67 unique modules, same selection as Phase231, with the expanded relocation
parameter coverage. Check the return code AND skip reasons.

```bash
"${PHASE232_PYTHON:?}" - <<'PY' > "${PHASE232_PARENT:?}/regression.log" 2>&1
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ['PHASE232_TOOLING'])
workflow = root / '.github/workflows/phase232-riscv-call-relocation-compat.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 67 or len(set(paths)) != 67 or not all((root/p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-x', '-q', '-rs', *[str(root/p) for p in paths]]))
PY
PHASE232_STATUS=$?
printf 'regression_status=%s\n' "$PHASE232_STATUS"
tail -n 35 "$PHASE232_PARENT/regression.log"
```

## 4. Continue the original corpus experiment after the gate passes

Restore existing PHASE225 manifest, recorded PATH and interpreter variables if
needed; do not guess or regenerate old references. Use the fresh Phase232 CLI.
A corpus status 1 can denote an inconclusive recorded evaluation; inspect its
reasons. A `check` success denotes record integrity, not program approval.

```bash
test -s "${PHASE225_PARENT:?restore Phase225 result directory}/manifest.json"
env PATH="${PHASE225_RECORDED_PATH:?restore recorded PATH}" "${PHASE232_PYTHON:?}" "${PHASE232_CLI:?}" project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "${PHASE232_PARENT:?}/corpus" \
  --profile-output "${PHASE232_PARENT:?}/corpus-profile.json" \
  > "${PHASE232_PARENT:?}/corpus.log" 2>&1
PHASE232_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE232_STATUS"
tail -n 5 "$PHASE232_PARENT/corpus.log"
```

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE232_PYTHON:?}" "${PHASE232_CLI:?}" check \
  --input "${PHASE232_PARENT:?}/corpus/progress.json" \
  --profile-output "${PHASE232_PARENT:?}/check-cached-profile.json" \
  > "${PHASE232_PARENT:?}/check-cached.log" 2>&1
PHASE232_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE232_STATUS"
```

Run zero-cache comparison only after the cached check succeeds:

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE232_PYTHON:?}" "${PHASE232_CLI:?}" check \
  --input "${PHASE232_PARENT:?}/corpus/progress.json" --verification-cache-mib 0 \
  --profile-output "${PHASE232_PARENT:?}/check-no-cache-profile.json" \
  > "${PHASE232_PARENT:?}/check-no-cache.log" 2>&1
PHASE232_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE232_STATUS"
cmp "$PHASE232_PARENT/check-cached.log" "$PHASE232_PARENT/check-no-cache.log"
PHASE232_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE232_STATUS"
```

Return the commit SHA, real-linker test output, regression tail and all exit
statuses first. For a completed corpus run, also return assessment L1 reasons,
function-origin correspondence status and the top exclusive profile timings.
The Phase231 guide describes the broader changes and remaining proof limits.
