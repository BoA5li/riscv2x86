# Phase219 verification results

Base: remote Phase218 `e49995cee5b335c7d6e4f98a657bc5663d723d5c`,
tree `1fbcd9e522b742571a40e78d308f841b06c6f1a1` (identical local base tree).

## Final frozen-source regression

All 47 files selected by `.github/workflows/phase219-call-contracts.yml`:

```
551 passed in 389.90s (0:06:29)
```

The final run includes 28 new contract tests: native AMD64 local calls and frame
spills, nested calls, unbound PLT candidates, proved nonreturn control flow,
returning functions with misleading names, normal tail frames, wrong alignment,
entry-return-slot overlap, frame range limits, text relocations, malformed saved
state, overlapping writes, recursive dependencies, fake markers, changed callee
bytes, rehashed receipts, and preservation of pre-existing affine SP evidence.
RV64 tests use actual instruction encodings in ELF fixtures, including RA/SP
save/restore and corruption cases; they do not claim QEMU or hardware execution.

Earlier full runs of 547 and 550 tests passed before the additional proof guards
and SP evidence-join test. The final 551-test run supersedes those results and
was performed without editing verifier source files during execution.

## Additional existing consumers

An additional development regression over proof components, L0 materialization,
context resolution, external providers/requirements, runtime identity and the
original function ABI machine join reported:

```
101 passed, 3 skipped in 145.06s (0:02:25)
```

The skips require real RV GCC/QEMU, a real host dependency/runtime basis, and
available ptrace respectively. These are not verified runtime or ABI claims.

Changed Python syntax, all 9 Bash blocks in the guide (`bash -n`), and
`git diff --check` pass. Existing translation and formal layer admission tests
retain their strict conclusions; no full-program evidence rule was relaxed.

## Corpus scope

The original full GMP library files are not present locally. Diagnostic native
rebuilds can exercise recursive analysis but cannot replace the recorded RV64
and AMD64 images. Run the guide on the original retained files for actual GMP
results. The new producer proves only normal integer-register/frame lemmas in
recorded ELF coordinates and under explicit entry assumptions, not full ABI,
general object safety, exception/OS effects, load-bias invariance, termination,
canonical instance execution coverage or L3 intent. Program acceptance remains
unproved until those producers and their required inputs are connected.
