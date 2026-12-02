#!/usr/bin/env python3
"""Check retained machine facts AFTER declaration binding in both cache modes.

Uses the original retained-input reader and original machine analyzer. It does
not execute corpus programs, translate code or grant L1/program acceptance.
"""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'pytools'))
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.program_machine_prerequisites import derive
from riscv2x86_py.program_machine_call_declarations import attach
from riscv2x86_py.verification_session import session


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest',required=True)
    parser.add_argument('--function',required=True)
    parser.add_argument('--output',required=True)
    args=parser.parse_args()
    out=Path(args.output).absolute()
    if out.exists() or out.is_symlink():parser.error('output must be a new directory')
    out.mkdir(parents=True)
    try:
        records=[]
        for name,budget in (('cached',256*1024*1024),('no-cache',0)):
            with session(budget) as profile:
                value=derive(args.manifest,args.function)
                for row in value['functions']:attach(row['facts'],[])
            with (out/(name+'-profile.json')).open('x') as stream:
                json.dump(profile.profile(),stream,indent=2)
            records.append({'manifest':value['manifest'],'functions':value['functions']})
        if records[0]!=records[1]:raise ValueError('L1_MACHINE_POST_BINDING_CACHE_MISMATCH_OR_INPUT_CHANGED')
        result={'scope':'retained-machine-post-binding-consistency-not-program-validation',
            'cacheResultsMatch':True,'functions':[{'side':r['side'],'factsIdentity':d.identity(r['facts'])}
                for r in records[0]['functions']], 'semanticApproval':False,'programProofProduced':False}
        with (out/'summary.json').open('x') as stream:json.dump(result,stream,indent=2)
        print(json.dumps(result));return 0
    except Exception as exc:
        result={'error':type(exc).__name__,'detail':str(exc),'semanticApproval':False}
        with (out/'failure.json').open('x') as stream:json.dump(result,stream,indent=2)
        print(json.dumps(result));return 2


if __name__=='__main__':raise SystemExit(main())
