"""Campaign for ordinary route candidates. P4 acceptance requires current replay."""
import argparse
from collections import Counter
import fcntl
import importlib
from pathlib import Path
import shutil
import subprocess
import sys

import phase467p_campaign as p
from phase467l_evidence import read, check, batch, result, corpus
from phase467_step7 import save, sha

BASE = '2a50a9aa1a0b4ac7d1b9758af731760a2054f07b'
GIB = 2**30


def schedule(records, reused):
    candidates = {k for k,r in records.items() if r['stage']=='route_candidate'}
    check(len(reused)==len(set(reused)) and set(reused)<=candidates,'invalid reuse membership')
    todo = sorted(candidates-set(reused))
    groups = p.groups(records,todo)
    check(sorted(k for g in groups for k in g['keys'])==todo,'incomplete partition')
    return groups


def inventory(records, keys):
    programs, fragments = Counter(),Counter()
    for k in keys:
        r = records[k]
        routes = r['plan']['routes']
        check(set(routes)=={loc for loc,row in r['fragments'].items()
                            if row['eligibility']=='eligible'}, k+' location mismatch')
        programs[p.route(r)] += 1
        fragments.update(routes.values())
    return dict(programs=dict(programs),fragments=dict(fragments))


def replay(a,records,items,programs,pins,back):
    from riscv2x86_py import l3_local_dispatch as d
    report = read(a.p4/'retest.json')
    expected = dict(pins,head=BASE,backends={k:pins['backends'][k] for k in ('control','atomic')})
    check(report['pins']==expected and not report['failedGroups'],'P4 dependency drift')
    folder, = a.p4.glob('*-local-atomic')
    receipt = read(folder/'accepted.json')
    attempt = (folder/receipt['attempt']).resolve(strict=True)
    keys = report['accepted']
    check(attempt.parent==folder and receipt['pins']==expected and keys and
          receipt['group']==dict(name='local-atomic',pilot=True,keys=keys)
          and receipt['summary']==sha(attempt/'result/summary.json'),'P4 receipt drift')
    inv = read(attempt/'invocation.json')
    check(inv['pins']==expected and inv['group']==receipt['group']
          and '--closed-program' in inv['cmd'],'P4 invocation drift')
    root = attempt/'result'
    check(read(root/'plan.json')['backendDigests']['local-atomic']==d.digest(back['atomic']),
          'P4 backend drift')
    doc = read(root/'summary.json')
    p.validate_summary(doc,keys,records,attempt/'input','local-atomic')
    b = root/'local-atomic/batch'
    bid,rows = batch(b/'batch-evaluation.json')
    check(set(rows)==set(keys),'P4 membership')
    all_members = []
    for k in keys:
        data = programs[k][0]
        _,_,src = result(b,rows[k],data)
        check(src==attempt/'input'/(k+'.c') and doc['cases'][k]['batchIdentity']==bid
              and p.route(records[k])=='local-atomic','P4 source or batch')
        demand = p.demand(a.m,items[k],data,records[k])
        members,routes = d.inspect(b.parent,rows[k],src,True)
        check(members==demand and routes==records[k]['plan']['routes'],'P4 replay drift')
        all_members.extend(members.values())
    d.coverage(read(b/'batch-evaluation.json')['l3Coverage'],all_members,True)
    return dict(keys=keys,batch=bid,receipt=sha(folder/'accepted.json'),source=str(folder))


def backends(a):
    catalog = a.out/'backends'
    catalog.mkdir(exist_ok=True)
    back = {}
    for n in ('control','atomic','lrsc'):
        mod = importlib.import_module('riscv2x86_py.l3_'+n+'_backend')
        folder = catalog/n
        if not folder.exists():
            check(a.action=='prepare' and not folder.is_symlink(),'missing backend '+n)
            source = ((a.p3 if n=='lrsc' else a.p4)/'backends'/n/'backend.json').resolve(strict=True)
            try:
                mod.validate(source)
            except ValueError as exc:
                if n!='lrsc' or str(exc)!='L3_LRSC_DEPENDENCIES_CHANGED':
                    raise
                check(shutil.disk_usage(a.out).free>(a.reserve_gib+1)*GIB,'disk before calibration')
                print('RECALIBRATE',n,flush=True)
                subprocess.run([sys.executable,'-u','-m',mod.__name__,'--control-backend',
                                str(back['control']),'--output',str(folder)],check=True)
            else:
                folder.symlink_to(source.parent,target_is_directory=True)
        path=(folder/'backend.json').resolve(strict=True)
        mod.validate(path)
        back[n]=path
        print('VALIDATED',n,read(path)['backendIdentity'],flush=True)
    return back


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','run','audit'])
    for n in ('m','p3','p4','out'):
        parser.add_argument('--'+n,type=lambda x:Path(x).resolve(),required=True)
    parser.add_argument('--jobs',type=int,default=4)
    parser.add_argument('--reserve-gib',type=int,default=6)
    parser.add_argument('--limit',type=int,help='maximum new batches for this invocation')
    parser.add_argument('--retry-blocked',action='store_true')
    parser.add_argument('--closed-program',action='store_true',required=True)
    a=parser.parse_args()
    check(a.jobs>0 and a.reserve_gib>=1 and (a.limit is None or a.limit>0),'invalid limits')
    check(a.action=='run' or (not a.retry_blocked and a.limit is None),'run options')
    check(a.out not in (a.m,a.p3,a.p4),'separate output required')
    a.out.mkdir(exist_ok=True,parents=True)
    lock=(a.out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    head=p.revision()
    subprocess.run(['git','merge-base','--is-ancestor',BASE,head],check=True)
    diff=subprocess.check_output(['git','diff','--no-renames','--name-only',BASE,head],text=True)
    check(set(diff.splitlines()) <= {'experiment/phase467q_campaign.py',
          'pytools/tests/test_phase467q_campaign.py'},'changes outside Q scheduler')
    m=read(a.m/'summary.json')
    front=Path(m['frontend']).resolve(strict=True)
    check(sha(front)==m['frontendDigest'],'frontend drift')
    fresh=a.m/'fresh'
    records=read(fresh/'cases.json')
    programs=corpus.corpus()
    bid,items=batch(fresh/'discovery/batch/batch-evaluation.json')
    check(bid==m['batchIdentity'] and items.keys()==records.keys()==programs.keys(),'baseline drift')
    back=backends(a)
    pins=dict(head=head,batch=bid,cases=sha(fresh/'cases.json'),frontend=sha(front),
              backends={k:sha(v) for k,v in back.items()})
    reuse=replay(a,records,items,programs,pins,back)
    groups=schedule(records,reuse['keys'])
    candidates=sorted(k for k,r in records.items() if r['stage']=='route_candidate')
    counts=inventory(records,candidates)
    todo=[k for g in groups for k in g['keys']]
    check(sum(counts['fragments'].values())==sum(m['routes'].values())
          and len(candidates)==m['stages']['route_candidate'],'baseline counts')
    plan=dict(pins=pins,reuse=reuse,groups=groups,closedProgram=True,
              candidates=counts,scheduled=inventory(records,todo),
              baselineOtherStages=dict(Counter(v['stage'] for v in records.values()
                                                if v['stage']!='route_candidate')))
    file=a.out/'plan.json'
    check(p.revision()==head,'revision drift')
    if file.exists():
        check(read(file)==plan,'campaign drift')
    else:
        check(a.action=='prepare','prepare first')
        save(file,plan)
    print('CANDIDATES',counts,'REPLAYED',len(reuse['keys']),flush=True)
    print('SCHEDULED',len(todo),'BATCHES',len(groups),plan['scheduled'],flush=True)
    if a.action=='prepare':
        print('PREPARED',file,'FREE GiB',round(shutil.disk_usage(a.out).free/GIB,2))
        return
    accepted,blocked,pending=[],[],[]
    started=0
    paused=False
    for i,g in enumerate(groups):
        folder=a.out/f"{i:03d}-{g['name']}"
        receipt=folder/'accepted.json'
        rejected=folder/'blocked.json'
        if not receipt.exists():
            if rejected.exists() and not a.retry_blocked:
                blocked.append(dict(index=i,keys=g['keys'],detail=read(rejected)))
                continue
            if a.action=='audit' or (a.limit is not None and started>=a.limit):
                pending.extend(g['keys'])
                continue
            if shutil.disk_usage(a.out).free <= (a.reserve_gib+1)*GIB:
                paused=True
                pending.extend(g['keys'])
                continue
            started+=1
        a.mode='audit' if a.action=='audit' else 'pilot' if g['pilot'] else 'continue'
        try:
            p.execute(a,g,folder,pins,records,programs,items,front,back)
        except p.Blocked as exc:
            save(rejected,exc.args[0])
            blocked.append(dict(index=i,keys=g['keys'],detail=exc.args[0]))
        else:
            accepted.extend(g['keys'])
    failed=[k for b in blocked for k in b['keys']]
    check(sorted(reuse['keys']+accepted+failed+pending)==candidates,'partition drift')
    check(p.revision()==head and sha(front)==pins['frontend'] and
          all(sha(v)==pins['backends'][k] for k,v in back.items()),'dependency drift')
    summary=dict(pins=pins,accepted=accepted,replayed=reuse['keys'],blockedGroups=blocked,
                 pending=pending,pausedForDisk=paused,semanticApproval=False,
                 acceptedInventory=inventory(records,accepted+reuse['keys']))
    save(a.out/(a.action+'.json'),summary)
    print('REPLAYED',len(reuse['keys']),'NEW ACCEPTED',len(accepted),
          'UNACCEPTED IN BLOCKED GROUPS',len(failed),'PENDING',len(pending),'DISK PAUSE',paused)
    if paused or blocked or (pending and a.action=='audit'):
        raise SystemExit(4 if paused else 3)


if __name__=='__main__':
    main()
