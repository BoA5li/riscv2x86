"""Reinspect original compiler scopes. Never write fresh facts into an old approval."""
import argparse
import json
from pathlib import Path
from phase454_l3 import check, read
from riscv2x86_py.automatic_batch_cli import inspect_entry_points
from riscv2x86_py.l3_control_spec import signature, scope_matches_region
from riscv2x86_py.l3_trace_support import digest


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pilot',type=Path)
    parser.add_argument('--clang',required=True)
    args=parser.parse_args()
    root=args.pilot.resolve()
    audit=read(root/'audit.json')
    check(audit['defaultBatch']==read(root/'batch/batch-evaluation.json')['batchIdentity'],'Wrong batch')
    wanted={(root/'input'/(key+'.c')).resolve() for key in audit['requiresExecution']}
    seen=set()
    for path in sorted(root.rglob('*.l3-intent-production.json')):
        if path.relative_to(root).parts[0]=='configured':
            continue
        req=read(path).get('request') or {}
        if not req.get('sourcePath') or Path(req['sourcePath']) not in wanted:
            continue
        src=Path(req['sourcePath'])
        check(src not in seen and req['sourceDigest']==digest(src),'Duplicate or changed input')
        seen.add(src)
        relevant=[x for x in req['candidates'] if x['finding']['l2SemanticProfile']['patternKind']
                  in ('asm_goto','jump','branch','atomic')]
        if not relevant:
            continue
        print(src.name,src.read_text(),flush=True)
        _,fresh=inspect_entry_points(src,clang=args.clang,target_isa='riscv64',translation_only=True)
        for item in relevant:
            f=item['finding']
            frag=f['fragment']
            authority=frag['compilerFragmentAuthority']
            fid=authority['functionIdentity']
            key=authority['fragmentBindingKey']
            a=f['approvalArtifact']
            print('fragment',frag['id'],'sidecar',bool(a.get('l2AuthoritySidecar')),
                  'lrsc',bool(a.get('l2LrscProofFacts')),'offsets',key['beginOffset'],key['endOffset'])
            for label,functions in [('archived',item['compilerFunctions']),('fresh',fresh)]:
                matches=[fn for fn in functions if fn.get('functionId')==fid and fn.get('sourceDigest')==req['sourceDigest']]
                if len(matches)!=1:
                    print(label,'binding mismatch',len(matches))
                    continue
                fn=matches[0]
                scope=fn.get('compilerAtomicFunctionScope') or {}
                result={k:fn.get(k) for k in ('parameterTypes','pointerParameters','returnType','arity')}
                result.update(scope=scope.get('scope'),regionMatch=scope_matches_region(scope,key),
                              continuation=bool(fn.get('compilerContinuationSites') or (fn.get('compilerControlRegion') or {}).get('labels')),
                              controlRegion=fn.get('compilerControlRegion'),
                              callFacts=sorted(k for k in fn if 'Call' in k or 'Signature' in k))
                if f['l2SemanticProfile']['patternKind']!='atomic':
                    try:
                        signature(fn)
                        result['controlSignature']='accepted'
                    except (ValueError,KeyError,TypeError) as exc:
                        result['controlSignature']=str(exc)
                print(label,json.dumps(result))
            for k in ('l2AsmGotoProofFacts','l2AtomicProofFacts','l2LrscProofFacts'):
                facts=a.get(k)
                if isinstance(facts,dict):
                    print(k,sorted(facts),json.dumps({n:v for n,v in facts.items() if
                          isinstance(v,(str,int,bool)) and any(t in n.lower() for t in
                          ('condition','binding','index','width','address','operation','role'))})[:1800])
    check(seen==wanted,'Missing input records '+str(sorted(wanted-seen)))
    print('Scope inspection complete. No execution or approval.')


if __name__=='__main__':
    main()
