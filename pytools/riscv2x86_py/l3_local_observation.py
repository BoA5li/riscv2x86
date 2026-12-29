"""Bounded, calibrated execution of local stack RMW regions, separate from batch approval."""
import json
from pathlib import Path
from . import l3_atomic_backend as amo, l3_lrsc_backend as lrsc
from .l3_local_region import instructions, window, need
from .l3_trace_support import Elf, digest, identity, require_json_match, save
from .local_rmw_probe import audit


def observe(plan, probe, trace, shapes, count):
    pcs,loop=plan['pcs'],plan['retryPCs']
    width=probe['operation']['width_bits']//8
    step=0
    groups=amo.memory_by_step(trace)
    need(count>0 and len(trace['paths'])==count,'COUNT')
    results=[]
    for i,path in enumerate(trace['paths']):
        actual=path['pcs']
        need(path['exit']==plan['region']['end'] and len(pcs)<=len(actual)<=128,'EXIT')
        repeats=0
        if loop:
            repeats,rem=divmod(len(actual)-len(pcs),len(loop))
            begin=pcs.index(loop[0])
            need(pcs[begin:begin+len(loop)]==loop and not rem and
                 actual==pcs[:begin]+loop*repeats+pcs[begin:],'RETRY_PATH')
        else:
            need(actual==pcs,'PATH')
        initial=groups.get(step,[])
        need(len(initial)==1,'INITIAL_STORE')
        base=initial[0]['address']
        need(0<base<=2**64-width and base%probe['operation']['alignment_bytes']==0,'ALIGNMENT')
        attempt=0
        for pc in actual:
            events=groups.get(step,[])
            step+=1
            address,size=base,width
            if pc==plan['atomicPC']:
                expected=shapes['failure' if attempt<repeats else 'success']
                attempt+=1
            elif pc==pcs[0]:
                expected=['write']
            elif pc==pcs[-1] or (loop and pc==(loop[0] if plan['side']=='source' else plan.get('initialReadPC',pcs[1]))):
                expected=['read']
            elif str(pc) in plan['otherStores']:
                delta,size=plan['otherStores'][str(pc)]
                address=base+delta
                need(address+size<=base or address>=base+width,'STACK_OVERLAP')
                expected=['write']
            else:
                expected=[]
            need([e['access'] for e in events]==expected and all(
                (e['pc'],e['sample'],e['address'],e['size'])==(pc,i,address,size) for e in events),
                'CALLBACK_MISMATCH:'+str(i)+':'+hex(pc))
        need(attempt==1+repeats and (shapes['success'].count('write')==1 if loop else
             shapes['success'] in (['read'],['write'],['read','write'])),'COMPLETION')
        results.append(dict(sample=i,localAddress=base,attempts=attempt))
    need(all(0<=s<step for s in groups),'EXTRA_MEMORY')
    return results


def capture(root,side,probe,listing,backend_path):
    family=lrsc if probe.get('sequence') else amo
    backend=family.validate(backend_path)
    binary=root/side
    before=digest(binary)
    elf=Elf(binary)
    machine=243 if side=='source' else 62
    need(elf.machine==machine and elf.type==2,'FIXED_ELF_REQUIRED')
    plan=window(instructions(elf,probe['name'],listing),probe,side)
    work=root/(side+'-trace')
    count=audit(probe,(root/(side+'-run.out')).read_text())
    observed,stdout,evidence=family.capture(backend,side,binary,plan['region'],work,count,120)
    need(audit(probe,stdout)==count and before==digest(binary),'OUTCOME_CHANGED')
    raw=Path(evidence['rawTracePath'])
    command=work/'execute.command.json'
    need(digest(raw)==evidence['rawTraceDigest'] and digest(command)==evidence['commandRecordDigest'],'CHANGED')
    cmd=json.loads(command.read_text())
    argv=family.command(backend,side,binary,plan['region'],raw,evidence['token'])
    require_json_match(dict(command=list(map(str,argv)),returnCode=0,stdout=stdout,stderr='',timedOut=False),
                       cmd,'LOCAL_TRACE_COMMAND_CHANGED')
    replay=amo.parse_capture(raw.read_text(),evidence['token'],'riscv64' if side=='source' else 'x86_64',
                             plan['region'],count)
    require_json_match(observed,replay,'LOCAL_TRACE_REPLAY')
    results,shapes=check_trace(family,backend,side,probe,plan,replay,count)
    report=dict(scope='bounded-stack-rmw-observation',claimsL3=False,probeIdentity=probe['probeIdentity'],
                binary=before,backend=backend['backendIdentity'],window=plan,results=results,
                evidence=evidence,callbackShapes=shapes)
    save(work/'observations.json',report)
    return dict(identity=identity(report),completed=count,retries=sum(r['attempts']-1 for r in results))



def check_trace(family,backend,side,probe,plan,replay,count):
    if family is lrsc:
        shapes={k:lrsc.callback_shape(backend,side,probe['operation']['width_bits'],plan['orderingBits'],k)
                for k in ('failure','success')}
    else:
        outcomes=('failure','success') if plan['retryPCs'] else ('success',)
        shapes={k:amo.callback_shape(backend,side,plan['instruction'],k) for k in outcomes}
    results=observe(plan,probe,replay,shapes,count)
    return results,shapes
