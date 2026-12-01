# Phase228: original L1 object relations and derivation reuse

Base: `phase227-l1-relational-proof`, `fefac69ee04617602ab53da3d7b26352796a0480`.
Branch: `phase228-l1-memory-and-derivation-reuse`.

This change retains the original translator, project builds, observations and
strict program obligations. It does **not** complete the seven whole-program
L1 proofs, L2 instance coverage or missing L3 intent contracts. In particular,
GMP's pointer/void owner no longer fails merely because it has eight arguments;
without an explicit object entry contract it remains inconclusive, now with
`L1_TYPED_OBJECT_ENTRY_CONTRACT_REQUIRED`. Relocated function attribution,
variable-size objects, general loop invariants, external call effects, runtime
image events and caller discharge remain required where applicable.

## What changes

* The original SLEIGH relation handles up to 32 integer64/pointer parameters,
  including the RV64 eight argument registers and AMD64 six registers followed
  by caller stack slots. It handles void returns without comparing an undefined
  result register. Caller stack arguments are read-only entry assumptions.
* Explicit bounded public objects use logical byte arrays shared between ISAs,
  with independent physical bases, offsets and explicit same-object aliasing.
  The proof checks each reachable access's bounds, write permission and natural
  alignment, then compares every final public object array as well as integer
  returns and preserved registers. Initial objects must be fully initialized;
  declared lifetime, disjointness from private frames/code, and valid storage
  remain entry assumptions, **not** proved allocation or caller facts.
* A finite loop can prove only when all feasible execution paths are exhausted
  and return. The visit/step/time/solver budget never grants proof: any remaining
  feasible continuation is inconclusive. General loops still need inductive
  invariants/termination reasoning. This is not bounded-model-checking success.
* The original producer, `api-assess` input/request, original L1 validator and
  independent readback carry the same content-bound entry contract. Contracts
  select compiler `functionBindingIdentity`, not symbol names. Changed or foreign
  contracts reject. Scoped claims retain assumptions and discharge no global rule.
* The machine interprocedural derivation is reused by exact image bytes, symbol,
  freshly hashed SLEIGH/backend identities and all analysis budgets/languages.
  Results are isolated copies. Every public checker still validates live receipts
  and artifacts; decoder changes are checked before and after reuse. No receipt,
  path/mtime validity, approval or solver result is put in this pure cache.
* Inside one evidence inspection, the just-checked inventory is handed directly
  to function-proof readback rather than recursively checked again. A separate
  public function check always starts a fresh traversal. Original observation
  readback likewise consumes its freshly checked execution receipt's comparator
  result rather than comparing the same logs again immediately.

Public byte-state relations cover single-threaded architectural final states,
not volatile/atomic/concurrent traces, timing, asynchronous events or complete C
source definedness. An explicit entry contract narrows the theorem domain and
must never be inferred from successful finite test cases or treated as a
whole-GMP contract.

## 1. Set up a new worktree

Run each block separately in the same shell. Stop if a block fails. Existing
Phase227 results are retained for comparison; they are not current proof authority.

```bash
export REPO=/root/src/poc_trans/path_b/riscv2x86
export PREP_ROOT="$REPO/experiment/results/gmp-linux-prepare-Q0FqGS"
test -d "${PREP_ROOT:?}" && test -s "${PHASE225_PARENT:?}/manifest.json"
```

```bash
git -C "${REPO:?}" fetch origin phase228-l1-memory-and-derivation-reuse
```

```bash
PHASE228_TOOLING=$(mktemp -d "${PREP_ROOT:?}/tooling-phase228-XXXXXX") && export PHASE228_TOOLING
git -C "${REPO:?}" worktree add --detach "${PHASE228_TOOLING:?}" origin/phase228-l1-memory-and-derivation-reuse
git -C "${PHASE228_TOOLING:?}" rev-parse HEAD
```

```bash
PHASE228_PARENT=$(mktemp -d "${PHASE225_PARENT:?}/phase228-XXXXXX") && export PHASE228_PARENT
export PYTHONPATH="${PHASE228_TOOLING:?}/pytools"
export PYTHONDONTWRITEBYTECODE=1
export PHASE228_CLI="${PHASE228_TOOLING:?}/experiment/automate_native_project.py"
printf 'PHASE228_PARENT=%s\n' "$PHASE228_PARENT"
```

Keep the previously checked `PHASE225_PYTHON` and `PHASE225_RECORDED_PATH`. Do not
replace either with the current shell environment without checking the original
captured context. These commands use a child environment, not global PATH edits.

## 2. Regression

```bash
"${PHASE225_PYTHON:?}" - <<'PY' > "${PHASE228_PARENT:?}/regression.log" 2>&1
import os, re, subprocess, sys
from pathlib import Path
root = Path(os.environ['PHASE228_TOOLING'])
workflow = root / '.github/workflows/phase228-l1-objects-and-reuse.yml'
paths = re.findall(r'^          (pytools/tests/\S+\.py)$', workflow.read_text(), re.M)
if len(paths) != 60 or len(set(paths)) != 60 or not all((root / p).is_file() for p in paths):
    raise SystemExit('Regression selection invalid')
raise SystemExit(subprocess.call([sys.executable, '-m', 'pytest', '-q', '-rs', *[str(root / p) for p in paths]]))
PY
PHASE228_STATUS=$?
printf 'regression_status=%s\n' "$PHASE228_STATUS"
tail -n 15 "${PHASE228_PARENT:?}/regression.log"
```

Require exit 0 and inspect skips. The CI cross-compiler job separately exercises
original generated translation at O0/O2/O3. Hand-encoded decoder tests are not
GMP runtime evidence.

## 3. Re-run the same original corpus manifest

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE228_CLI:?}" project-corpus --manifest "${PHASE225_PARENT:?}/manifest.json" --output "${PHASE228_PARENT:?}/corpus" --profile-output "${PHASE228_PARENT:?}/corpus-profile.json" > "${PHASE228_PARENT:?}/corpus.log" 2>&1
PHASE228_STATUS=$?
printf 'corpus_status=%s\n' "$PHASE228_STATUS"
tail -n 2 "${PHASE228_PARENT:?}/corpus.log"
```

The existing corpus command returns 1 for an accounted workflow, 3 when not
accounted and 2 for an exception. Exit 1 does not establish semantic acceptance.
The original manifest still contains one configured seed, not the complete GMP
corpus. Missing entry contracts, general loops/call effects, source exclusion and
missing intent remain explicit outcomes; no strict gate is downgraded.

## 4. Independently check cached and uncached

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE228_CLI:?}" check --input "${PHASE228_PARENT:?}/corpus/progress.json" --profile-output "${PHASE228_PARENT:?}/check-cached-profile.json" > "${PHASE228_PARENT:?}/check-cached.log" 2>&1
PHASE228_STATUS=$?
printf 'check_cached_status=%s\n' "$PHASE228_STATUS"
```

```bash
env PATH="${PHASE225_RECORDED_PATH:?}" "${PHASE225_PYTHON:?}" "${PHASE228_CLI:?}" check --input "${PHASE228_PARENT:?}/corpus/progress.json" --verification-cache-mib 0 --profile-output "${PHASE228_PARENT:?}/check-no-cache-profile.json" > "${PHASE228_PARENT:?}/check-no-cache.log" 2>&1
PHASE228_STATUS=$?
printf 'check_no_cache_status=%s\n' "$PHASE228_STATUS"
```

```bash
cmp "${PHASE228_PARENT:?}/check-cached.log" "${PHASE228_PARENT:?}/check-no-cache.log"
PHASE228_STATUS=$?
printf 'check_comparison_status=%s\n' "$PHASE228_STATUS"
```

All three statuses must be zero. New independent checks rederive receipts under
the current verifier. Compare semantic conclusions and work counts to Phase227;
verifier and receipt identities intentionally change. Do not compare raw old/new
receipt bytes as a semantic invariant. Uncached checking intentionally remains
expensive and disables every pure cache.

## Optional explicit entry contracts

`api-assess --l1-function-contracts /absolute/entry-contracts.json` carries the
contract through the same original assessment/request/validator/readback path.
Use a **fresh current** preflight and a new output directory. Existing old
verifier-bound preflights are not silently upgraded. The structure is:

```json
{
  "schemaVersion": "riscv2x86.original-L1-function-entry-contracts.v1",
  "projectEvaluationIdentity": "<current checked project identity>",
  "functions": [{
    "functionBindingIdentity": "<current compiler-owned binding identity>",
    "objectContract": {
      "schemaVersion": "riscv2x86.l1-object-entry-contract.v1",
      "objects": [{"objectId": "buffer", "bytes": 8, "alignment": 8, "writable": true, "initialized": true}],
      "bindings": [{"parameterIndex": 0, "objectId": "buffer", "offsetBytes": 0}]
    }
  }]
}
```

This is a schema example, **not a GMP contract**. Sizes/permissions/initialization
and aliases must follow the actual declared input domain and original interface.
All pointer parameters must be bound; bindings to the same object express aliasing.
Distinct objects are assumed disjoint for the call. A checked theorem under this
contract does not prove a caller supplies legal objects or discharge an external
callee's effects. Unmatched/duplicate bindings and changes are rejected.

## Compact results to return

Return `git rev-parse HEAD`, regression summary/statuses, both check statuses and
comparison status, and the following current profiles/receipt summaries. Do not
re-upload the historical proof-input archive.

```bash
"${PHASE225_PYTHON:?}" - <<'PY'
import json, os
from pathlib import Path
root = Path(os.environ['PHASE228_PARENT'])
for name in ('corpus-profile.json', 'check-cached-profile.json', 'check-no-cache-profile.json'):
    p = root / name
    if not p.is_file(): print('MISSING:', p); continue
    value = json.loads(p.read_text())
    print('PROFILE:', name, 'wallSeconds:', value.get('wallSeconds'))
    print('memoization:', json.dumps(value.get('memoization'), ensure_ascii=False))
    rows = value.get('timings', {})
    for key, row in sorted(rows.items(), key=lambda x: x[1].get('exclusiveSeconds', 0), reverse=True)[:10]:
        print('TIMING:', key, json.dumps(row))
for p in sorted((root / 'corpus').rglob('l1-function-proofs.json')):
    value = json.loads(p.read_text())
    print('FUNCTION_PROOFS:', p, value.get('statusCounts'))
    for row in value.get('functions', []):
        proof = row.get('proof') or {}
        print(json.dumps({k: row.get(k) for k in ('functionAstPath', 'functionBindingIdentity', 'status', 'reasonCodes')}, ensure_ascii=False))
        print('scope:', proof.get('scope'), 'entryContract:', json.dumps(proof.get('entryContract'), ensure_ascii=False))
print('SUMMARY_COMPLETE_NOT_PROGRAM_ACCEPTANCE')
PY
```

Performance acceptance is measured on the same host/manifests: fewer machine
rederivations and duplicate dependency traversals with unchanged semantic
conclusions. The entire 87-minute Phase227 cost is not promised eliminated:
remaining repeated project/AST/source-manifest validation is outside this change.
