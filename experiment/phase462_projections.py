"""Bounded projected-fragment measurements. No production coverage credit."""
import argparse
import json
import tempfile
from pathlib import Path
from phase454_l3 import check,read
from phase458_routes import discovery,digest
from riscv2x86_py.approved_replacement import approved_replacement
from riscv2x86_py.l3_control_backend import capture,validate
from riscv2x86_py.l3_trace_support import run,save,require_json_match
from riscv2x86_py.l3_projection_window import compare

from riscv2x86_py.l3_projection_measurement import prepare,driver,VALUES


def measure(work,backend,fn,projection,side,code):
    window,region=prepare(work,backend,fn,projection,side,code,run=run,driver=driver)
    work=work/side
    trace,stdout,receipt=capture(backend,side,work/'marked',region,work/'capture',len(VALUES),120)
    check(len(stdout.splitlines())==len(VALUES),'Invocation count')
    result,bases=compare(projection,trace,window,len(VALUES))
    save(work/'result.json',dict(result=result,receipt=receipt,region=region,trace=trace,
                                 window=window,bases=bases,projection=projection))
    return stdout,result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pilot',type=Path)
    parser.add_argument('--control-backend',type=Path,required=True)
    args=parser.parse_args()
    backend=validate(args.control_backend)
    root=args.pilot.resolve()
    audit=read(root/'audit.json')
    check(audit['defaultBatch']==read(root/'batch/batch-evaluation.json')['batchIdentity'],'Batch mismatch')
    dest=Path(tempfile.mkdtemp(dir=Path('experiment/results').resolve(),prefix='phase462-projections-'))
    print('OUT='+str(dest),flush=True)
    seen=set()
    matched={}
    errors={}
    for path in sorted(root.rglob('*.l3-intent-production.json')):
        if path.relative_to(root).parts[0]=='configured':continue
        doc=read(path)
        req=doc.get('request') or {}
        source=Path(req.get('sourcePath',''))
        if source.parent!=root/'input' or source.stem not in audit['requiresExecution']:continue
        check(source.stem not in seen and digest(source)==req['sourceDigest'],'Source mismatch')
        seen.add(source.stem)
        require_json_match(discovery.produce(req),doc['response'],'Discovery changed')
        items=req['candidates']
        for index,item in enumerate(items):
            f=item['finding']
            functions=item['compilerFunctions']
            projection=discovery.analyze(f,functions).get('logicalProjection')
            if projection is None:continue
            key=source.stem+'-'+str(index)
            work=dest/key
            work.mkdir()
            try:
                fid=f['fragment']['compilerFragmentAuthority']['functionIdentity']
                fn,=[x for x in functions if x['functionId']==fid]
                check(sum(x['finding']['fragment']['compilerFragmentAuthority']['functionIdentity']==fid
                          for x in items)==1,'Multiple fragments in same function')
                data=source.read_bytes()
                target=data
                limit=len(data)
                for finding in sorted((x['finding'] for x in items),key=lambda x:x['rewriteBeginOffset'],reverse=True):
                    a,b=finding['rewriteBeginOffset'],finding['rewriteEndOffset']
                    check(0<=a<b<=limit and data[a:b].decode()==finding['rawSourceText'],'Extent mismatch')
                    target=target[:a]+approved_replacement(finding).encode()+target[b:]
                    limit=a
                left,s=measure(work,backend,fn,projection,'source',data)
                right,t=measure(work,backend,fn,projection,'target',target)
                check(left==right and s==t,'Projection differential mismatch')
                matched[key]=s
                print(key,s,flush=True)
            except Exception as exc:
                import traceback
                traceback.print_exc()
                errors[key]=str(exc)
    save(dest/'summary.json',dict(matched=matched,errors=errors,claimsL3=False))
    check(seen==set(audit['requiresExecution']) and matched and not errors,'Projection measurements incomplete')


if __name__=='__main__':
    main()
