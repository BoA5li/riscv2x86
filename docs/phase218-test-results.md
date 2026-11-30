# Phase218 verification results

Base: remote `phase217-proof-boundaries`, `88abcd7542ec48085e1aac349139431b5d97f5fe`.
The local base commit has the identical tree `e5723679f6608ddf6df0ccb16ea934c94db4ee33`.

## Frozen-source regression

All 46 files selected by `.github/workflows/phase218-machine-exits.yml`:

```
523 passed in 402.62s (0:06:42)
```

This final run was performed without changing verifier sources. An earlier run
during development correctly rejected receipts after verifier source edits; that
run is superseded, not counted as a successful regression.

## Additional parser and proof consumers

`test_program_proof_components.py`, `test_native_l0_materialization.py`,
`test_native_context_resolution.py`, `test_native_external_providers.py`,
`test_native_external_requirements.py`, `test_native_runtime_identity.py`,
`test_function_abi_machine_join.py`:

```
101 passed, 3 skipped in 169.84s (0:02:49)
```

The skips require actual RV GCC/QEMU toolchains, a real host dependency/runtime
basis, and available ptrace respectively. They are not verified runtime claims.

Changed Python sources parse successfully; all 9 Bash blocks in the guide pass
`bash -n`; `git diff --check` passes. New tests include actual AMD64 linked PLT
bytes, synthetic ELF-wrapped actual RV64 trampoline encodings, modified bytes and
relocations, unknown versus violated alignment, declaration-ID counterexamples,
and three-process independent-check orchestration with overwrite rejection.

The original two complete GMP library byte sequences are not present locally.
Native diagnostic rebuilds are not substitutes for those images. Run the guide
against the existing retained files to obtain the actual corpus result. These
tests do not establish full GMP ABI, access, execution coverage or L0–L3 approval.
