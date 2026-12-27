"""Compile and delimit projected observations without granting L3 credit."""
import re
from .l3_trace_support import run,save
from .l3_control_deployment import label_assembly
from .l3_projection_window import plan
from .compiler_memory_signature import type_fact


def check(ok, message):
    if not ok:
        raise ValueError(message)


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


def prepare(work,backend,fn,projection,side,code,*,run=run,driver=driver):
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
    # Keep RV instruction offsets stable for the object-to-image proof.
    if side=='source': flags.append('-Wl,--no-relax')
    for variant in ('plain','marked'):
        run([cc,*flags,'-no-pie',variant+'.s','driver.c','-o',variant],work,variant)
    if not (private and side=='source'):
        run([cc,*flags,'-gdwarf-4','-fdebug-prefix-map='+str(work.resolve())+'=.','-no-pie','input.c','driver.c','-o','layout'],work,'layout-build')
    window=plan(work,fn,projection,side)
    save(work/'window.json',window)
    region=dict(start=window['pcs'][0],end=window['end'],exits=[window['end']])
    return window,region
