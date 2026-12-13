# RV64 semantic corpus (400 programs)

The ZIP in this directory is the frozen corpus for framework baseline `4e839e6df7a2209062e02d468770829f92976197`.
It includes all 400 GNU C programs, the manifest, generator, and RV64 ELF object preflight results.

From the repository root:

```sh
python3 -m zipfile -e experiment/corpus/rv64-semantic-corpus-400.zip ./experiment/results
```

The extracted directory is `experiment/results/rv64-semantic-corpus-400`. Its README and manifest identify the user-mode, operand-interface, and environment-specific probes. The supplied results cover source compilation to ELF objects.
