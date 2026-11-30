#!/usr/bin/env python3
"""Read retained library images through the original machine analyzer."""
import argparse
import json
from pathlib import Path

from riscv2x86_py.program_machine_prerequisites import acquire, check
from riscv2x86_py.verification_session import session


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest')
    parser.add_argument('--function')
    parser.add_argument('--output')
    parser.add_argument('--check')
    parser.add_argument('--verification-cache-mib', type=int, default=256)
    parser.add_argument('--profile-output')
    args = parser.parse_args()
    if args.check:
        if any((args.manifest, args.function, args.output)):
            parser.error('--check cannot be combined with acquisition arguments')
    elif not all((args.manifest, args.function, args.output)):
        parser.error('--manifest, --function and --output are required')
    if not 0 <= args.verification_cache_mib <= 1024:
        parser.error('cache budget must be between 0 and 1024 MiB')
    profile = Path(args.profile_output) if args.profile_output else None
    if profile is not None and (profile.exists() or profile.is_symlink()):
        parser.error('profile output must be a new file')
    verification = None
    try:
        with session(args.verification_cache_mib * 1024 * 1024) as verification:
            result = check(args.check) if args.check else acquire(args.manifest, args.function, args.output)
        print(json.dumps({'analysisIdentity': result['analysisIdentity'],
                          'functions': [{
                              'side': row['side'],
                              'prerequisites': {k: row['facts']['machineControlPrerequisites'][k] for k in (
                                  'normalControlFlowClosed', 'stackPointerRelationChecked', 'reasonCodes',
                                  'stackReasonCodes', 'callSites', 'returnSites',
                                  'tailTransferCandidates', 'terminalCallSites', 'exitSites')},
                              'externalTransferIdentities': row['facts']['externalTransferIdentities'],
                              'normalFrameContract': row['facts']['derivedCallContracts']['rootContract'],
                              'analyzedFunctionCount': row['facts']['derivedCallContracts']['analyzedFunctionCount'],
                              'declaredFunctionBoundaryContradicted': row['facts']['declaredFunctionBoundaryContradicted']
                          } for row in result['functions']],
                          'scope': result['scope'], 'semanticApproval': False}, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({'error': type(exc).__name__, 'detail': str(exc), 'semanticApproval': False}))
        return 2
    finally:
        if profile is not None and verification is not None:
            profile.parent.mkdir(parents=True, exist_ok=True)
            with profile.open('x', encoding='utf-8') as stream:
                json.dump(verification.profile(), stream, indent=2, sort_keys=True)
                stream.write('\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
