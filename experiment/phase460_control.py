"""Rebuild the two control regressions and optionally execute a calibrated control route."""
import argparse
import hashlib
import json
import tempfile
import zipfile
from pathlib import Path
from phase454_l3 import CORPUS, check, demands, preserves_demand, read, rows, run
from phase458_routes import inspect, discovery, routes, digest
from riscv2x86_py.l3_control_spec import spec, samples, signature

# Regression expectations only. Never passed to the planner.
EXPECTED={'case_013':('asm_goto',25),'case_037':('jump',5)}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--frontend',type=Path,required=True)
    backend=parser.add_mutually_exclusive_group()
    backend.add_argument('--selections',type=Path)
    backend.add_argument('--control-backend',type=Path)
    backend.add_argument('--base-backend',type=Path)
    parser.add_argument('--jobs',type=int,default=1)
    args=parser.parse_args()
    check(args.frontend.is_file() and args.jobs>0,'Invalid frontend or jobs')
    corpus=Path('experiment/corpus/rv64-semantic-corpus-400.zip')
    check(hashlib.sha256(corpus.read_bytes()).hexdigest()==CORPUS,'Wrong corpus')
    with zipfile.ZipFile(corpus) as archive:
        members=[n for n in archive.namelist() if Path(n).name in {k+'.c' for k in EXPECTED}]
        sources={Path(n).stem:archive.read(n) for n in members}
    check(len(members)==len(sources)==len(EXPECTED),'Missing or duplicate inputs')
    root=Path('experiment/results')
    root.mkdir(exist_ok=True)
    out=Path(tempfile.mkdtemp(dir=root.resolve(),prefix='phase460-control-'))
    print('OUT='+str(out),flush=True)
    if args.base_backend:
        from riscv2x86_py.l3_control_backend import prepare
        prepare(args.base_backend,out/'control-backend')
        args.control_backend=out/'control-backend'/'backend.json'
    if args.control_backend:
        args.selections=out/'control-selections.json'
        args.selections.write_text(json.dumps(dict(schemaVersion=routes.SCHEMA,
            backends={'control':str(args.control_backend.resolve(strict=True))}),indent=2))
    initial=rows(run(out,set(sources),sources,args))
    capabilities=routes.load(args.selections) if args.selections else {'control'}
    check('control' in capabilities,'Control selection required')
    seen={}
    for path in sorted(out.rglob('*.l3-intent-production.json')):
        record=read(path)
        request=record.get('request') or {}
        source=Path(request.get('sourcePath',''))
        k=source.stem
        if k not in EXPECTED:continue
        check(k not in seen and source==out/'input'/(k+'.c') and source.read_bytes()==sources[k]
              and request['sourceDigest']==digest(source),'Input mismatch')
        check(discovery.produce(request)==record['response'],'Discovery changed')
        req=demands(out,initial[k])
        check(len(req)==1 and req[0]['eligibilityStatus']=='eligible'
              and [x['propertyId'] for x in req[0]['requiredProperties']]==['control.fragment-events']
              and all(initial[k]['programValidationLevels'][l]=='verified' for l in ('L0','L1','L2')),
              k+' baseline incomplete')
        result=inspect(request,{req[0]['fragmentId']:req[0]},capabilities)
        print(k,result,flush=True)
        check(result['intentReady'] and result['candidate']=='control',k+' intent refused')
        item,=request['candidates']
        control=spec(item['finding'],item['compilerFunctions'])
        fn,=[x for x in item['compilerFunctions'] if x['functionId']==control['functionId']]
        call=signature(fn)
        vectors=samples(control,call)
        check((control['kind'],len(vectors['inputs']))==EXPECTED[k] and call.get('inertPointers')==[2],
              k+' unexpected predicate coverage or ABI')
        print(k,control['predicate'],call['schemaVersion'],len(vectors['inputs']),'planned vectors')
        seen[k]=req
    check(seen.keys()==EXPECTED.keys(),'Missing compiler transcripts')
    print('PASS control preparation only')
    if not args.selections:
        print('No calibrated L3 execution requested.')
        return
    dest=out/'configured'
    batch=run(dest,set(sources),sources,args,args.selections)
    check(not batch['l3Coverage']['coverageErrorCases'],'Coverage audit failed')
    configured=rows(batch)
    check(set(configured)==set(sources),"Control batch membership mismatch")
    for k,row in configured.items():
        print(k,row["programValidationLevels"],row["l3Coverage"]["counts"],row.get("reasonCodes"),flush=True)
    for k,row in configured.items():
        req=demands(dest,row)
        counts=row['l3Coverage']['counts']
        check(preserves_demand(out,dest,k,sources[k],seen[k],req) and row['status']=='verified'
              and all(row['programValidationLevels'][l]=='verified' for l in ('L0','L1','L2','L3'))
              and all(counts.get(field)==1 for field in ('attempted','completeExecution','architecturalIntentVerified')),
              k+' incomplete control execution')
    print('PASS calibrated control execution')


if __name__=='__main__':
    main()
