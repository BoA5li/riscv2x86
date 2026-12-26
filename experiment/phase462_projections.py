"""Bounded projected-fragment measurements. No production coverage credit."""
import argparse
import json
import re
import tempfile
from pathlib import Path
from phase454_l3 import check,read
from phase458_routes import discovery,digest
from riscv2x86_py.approved_replacement import approved_replacement
from riscv2x86_py.l3_control_backend import capture,validate
from riscv2x86_py.l3_control_deployment import label_assembly
from riscv2x86_py.l3_trace_support import run,save,require_json_match
from riscv2x86_py.l3_projection_window import plan,compare
from riscv2x86_py.compiler_memory_signature import type_fact

VALUES=[0,1,0x80000000,0x8000000000000000,0xffffffffffffffff]


def driver(fn):
    sig=fn['compilerMemoryCallSignature']
    name=fn['name']
    check(re.fullmatch(r'[a-zA-Z_]\w*',name,re.ASCII) and sig['result']==type_fact('unsigned long')
          and [{k:v for k,v in p.items() if k!='declarationIdentity'} for p in sig['parameters']]
          ==[type_fact(t) for t in ('unsigned long','unsigned long','unsigned long *')],'Unsupported ABI')
    return '''#include <stdio.h>
extern unsigned long NAME(unsigned long,unsigned long,unsigned long *);
int main(void){
 unsigned long v[]={VALUES};
 for(unsigned i=0;i<sizeof(v)/sizeof(v[0]);i++){
    unsigned long cell=v[i], out=NAME(v[i],~v[i],&cell);
    printf("%u %016lx %016lx\\n",i,out,cell);
 }
 return 0;
}
'''.replace('VALUES',','.join(str(x)+'UL' for x in VALUES)).replace('NAME',name)


def measure(work,backend,fn,projection,side,code):
    check(side in ('source','target'),'Invalid projection side')
    work=work/side
    work.mkdir()
    cc=backend[side+'Compiler']
    flags=['-std=gnu11','-O0','-fno-lto','-DRV2X86_NO_MAIN']
    if side=='source':flags+=['-march=rv64gc','-mabi=lp64d']
    else:flags+=['-fPIC']
    (work/'input.c').write_bytes(code)
    (work/'driver.c').write_text(driver(fn))
    run([cc,*flags,'-S','input.c','-o','plain.s'],work,'compile')
    asm=(work/'plain.s').read_text()
    name=fn['name']
    start,=list(re.finditer(r'^'+re.escape(name)+r':\s*$',asm,re.M))
    stop,=list(re.finditer(r'^\s*\.size\s+'+re.escape(name)+r'\s*,',asm,re.M))
    check(start.start()<stop.start(),'Function extent')
    private=projection['domain']=='private-frame'
    if private and side=='target':
        marked=asm
    else:
        marked=asm[:start.start()]+label_assembly(asm[start.start():stop.start()],False)+asm[stop.start():]
    (work/'marked.s').write_text(marked)
    for variant in ('plain','marked'):
        run([cc,*flags,'-no-pie',variant+'.s','driver.c','-o',variant],work,variant)
    if not (private and side=='source'):
        run([cc,*flags,'-gdwarf-4','-no-pie','input.c','driver.c','-o','layout'],work,'layout-build')
    window=plan(work,fn,projection,side)
    save(work/'window.json',window)
    region=dict(start=window['pcs'][0],end=window['end'],exits=[window['end']])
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
