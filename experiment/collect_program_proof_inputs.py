#!/usr/bin/env python3
"""Export pinned original artifacts as text; no validation result is produced."""
import argparse
import json
from riscv2x86_py.native_program_proof_inputs import collect

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assessment', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--max-mib', type=int, default=256)
    args = parser.parse_args()
    try:
        value = collect(args.assessment, args.output, max_bytes=args.max_mib * 1024 * 1024)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({'collectionFailed': True, 'type': type(exc).__name__,
                          'detail': str(exc), 'semanticApproval': False}))
        return 2
    print(json.dumps(value))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
