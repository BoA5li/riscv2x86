# Phase227: original L1 machine-function relational proofs

Base: phase226-checked-l1-execution, 1d3fec6ebed73786b4e19fdcada10df3e493ed40.

## New proof capability

This change adds an actual proof backend, beyond process log comparisons:

* The original SLEIGH machine inventory selects and decodes the actual rebuilt
  function bytes. There is no new translation/lowering path.
* Original compiler AST paths and edited-instance identities select owners.
  Original API signature resolution and declaration witnesses check the fixed
  C interface on both pinned compilers. Names alone do not grant a binding.
  The compiled object's function bytes must match the linked region, with no
  unresolved object relocations in that region. Link-time rewriting/relaxation
  without this correspondence remains an explicit unsupported proof obligation.
* Byte-precise register aliases, integer P-code, feasible acyclic branches and
  private stack bytes are symbolically interpreted. Z3 checks equality for all
  input bit patterns, every feasible return, stack/return discipline and saved
  registers. AMD64 direction-flag preservation is checked. Return continuations
  and unspecified initial state are independent between ISAs.
* Private accesses must have constant offsets from entry SP, stay inside a
  bounded allocated frame (or the AMD64 red zone), avoid the caller return slot
  for writes and have proved natural alignment for 1/2/4/8-byte accesses. Partial writes and overlapping
  saved slots retain their byte semantics. Untouched private bytes are unknown,
  never silently zero. Required private-stack bytes are reported per side.
* The theorem assumes a valid ABI call, sufficient private stack storage and
  the pinned SLEIGH architectural semantics. It does not prove source C
  definedness, guest/runtime image identity, actual execution of an edited
  instance or whole-project equivalence.

Supported initial interface: 0--6 fixed 64-bit integer register parameters and
a 64-bit integer result, default C RV64/AMD64 ABI. Signed/unsigned bit patterns
are related as 64-bit machine inputs. Types are checked with original compiler
declarations/witnesses; no project-name or source-text rule selects a proof.

Internal C definitions may also be proved when the original inventory provides
their unambiguous emitted machine region. They do not need to be callable by an
external API harness. Original runtime API admission still rejects internal
definitions; only the static proof's declaration selection allows them.

Public memory/pointer contracts, calls, unresolved transfers, cycles requiring
invariants, unsupported operations/state, resource limits or solver unknown
remain inconclusive. Each owner is attempted independently; one unsupported
owner does not prevent proofs for others. Missing solver/solver identity is
an accounted unavailable proof capability, not an exception that stops the
original L1 observer or other validation jobs. A counterexample is function-scoped
and cannot automatically be promoted to a program-level counterexample under
a different input domain.

The original L1 adapter automatically emits l1-function-proofs.json whenever
it has compiler-bound machine inventory. The claim consumer and independent
original evaluation checker verify the file, its exact build/inventory binding,
compiler witness artifacts, current verifier and loaded Z3 library/Python source
identities, then rerun the proof. Advertised booleans/sealed JSON are not proof.

## What this does NOT complete

The seven strict whole-program L1 obligations remain intact. New function
theorems appear in claimConsumption.functionRefinement and are never consumed
as wider program/ABI/image/object proofs. For the existing GMP sec_powm owner,
its pointer parameters and void result are outside this backend's initial
domain, so its function theorem remains inconclusive. This change cannot make
the current GMP strict L1 result verified. It supplies a reusable real proof
capability for applicable functions, not complete GMP pointer/loop proofs.

## Verification procedure

Preserve existing outputs. The following assumes the checked Phase225 input
manifest, recorded PATH and pinned Python variables still exist.

1. Prepare the new version and a fresh directory; stop if any command fails:

```bash
git -C "${REPO:?}" fetch origin phase227-l1-relational-proof
PHASE227_TOOLING=$(mktemp -d "${PREP_ROOT:?}/tooling-phase227-XXXXXX") && export PHASE227_TOOLING
rmdir "${PHASE227_TOOLING:?}"
git -C "${REPO:?}" worktree add --detach "${PHASE227_TOOLING:?}" origin/phase227-l1-relational-proof
git -C "${PHASE227_TOOLING:?}" rev-parse HEAD
PHASE227_PARENT=$(mktemp -d "${PHASE225_PARENT:?}/phase227-XXXXXX") && export PHASE227_PARENT
export PYTHONPATH="${PHASE227_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE227_CLI="${PHASE227_TOOLING:?}/experiment/automate_native_project.py"
```

2. Execute the full regression selection. The cross-compiler test is explicitly
skipped if the RV64 compiler is absent; a skip is not proof of cross-ISA support.

```bash
python3 - <<'PY' > "${PHASE227_PARENT:?}/regression.log" 2>&1
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ['PHASE227_TOOLING'])
workflow = root / '.github/workflows/phase227-l1-function-proofs.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if not paths or len(paths) != len(set(paths)) or not all((root/p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-x', '-q', '-rs',
                                 *[str(root/p) for p in paths]]))
PY
PHASE227_STATUS=$?
printf 'regression_status=%s\n' "$PHASE227_STATUS"
tail -n 30 "${PHASE227_PARENT:?}/regression.log"
```

The new real-compiler test uses the existing native translation planner and
preserve_edits operation, cross-compiles both actual inputs at O0/O2/O3, then
proves their machine relation. It is not a new translator or a guest execution
test. Compiler frontend ingress in host binding fixtures remains fixture-owned.

3. Replay the original corpus route in the previously checked environment:

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE227_CLI:?}" project-corpus \
  --manifest "${PHASE225_PARENT:?}/manifest.json" \
  --output "${PHASE227_PARENT:?}/corpus" \
  --profile-output "${PHASE227_PARENT:?}/corpus-profile.json" \
  > "${PHASE227_PARENT:?}/corpus.log" 2>&1
PHASE227_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE227_STATUS"
```

Exit 1 can be an accounted inconclusive result. It is not full semantic approval.

4. Independently check the NEW checkpoint with and without the cache:

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE227_CLI:?}" check \
  --input "${PHASE227_PARENT:?}/corpus/progress.json" \
  --profile-output "${PHASE227_PARENT:?}/check-cached-profile.json" \
  > "${PHASE227_PARENT:?}/check-cached.log" 2>&1
PHASE227_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE227_STATUS"
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE227_CLI:?}" check \
  --input "${PHASE227_PARENT:?}/corpus/progress.json" --verification-cache-mib 0 \
  --profile-output "${PHASE227_PARENT:?}/check-no-cache-profile.json" \
  > "${PHASE227_PARENT:?}/check-no-cache.log" 2>&1
PHASE227_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE227_STATUS"
cmp "${PHASE227_PARENT:?}/check-cached.log" "${PHASE227_PARENT:?}/check-no-cache.log"
PHASE227_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE227_STATUS"
```

All three statuses must be zero. Matching error logs are not a successful check.

5. Supply a compact proof summary, not repeated binary/Base64 exports:

```bash
python3 - <<'PY'
import json, os
from pathlib import Path
root = Path(os.environ['PHASE227_PARENT']) / 'corpus'
count = 0
for path in sorted(root.rglob('l1-function-proofs.json')):
    count += 1
    value = json.loads(path.read_text())
    print('FUNCTION_PROOFS:', path)
    print('COUNTS:', value['statusCounts'])
    print('OWNERS_ACCOUNTED:', value['allEditedFunctionOwnersAccounted'])
    for row in value['functions']:
        print('FUNCTION:', row['functionAstPath'], row['status'], row['reasonCodes'])
        print('THEOREM:', json.dumps(row.get('proof'), ensure_ascii=False))
    assessment = json.loads((path.parent/'obligation-assessment.json').read_text())
    print('STRICT_L1:', assessment['l1Status'], assessment['l1ReasonCodes'])
    finite = assessment['claimConsumption'].get('finiteL1')
    print('FINITE_L1:', json.dumps(finite, ensure_ascii=False))
print('PROOF_FILE_COUNT:', count)
PY
```

Return the SHA, regression/skip summary, corpus/check exit codes and step 5 output.
