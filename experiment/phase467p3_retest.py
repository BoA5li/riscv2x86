"""New campaign directory. Historical inputs select pilots only, never grant acceptance."""
import argparse
import fcntl
import importlib
from pathlib import Path
import shutil
import subprocess
import sys

import phase467p_campaign as p
from phase467l_evidence import check, read, corpus, batch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('m','previous','calibration','out'):
        parser.add_argument('--'+name,type=lambda s:Path(s).resolve(),required=True)
    parser.add_argument('--closed-program',action='store_true',required=True)
    parser.add_argument('--jobs',type=int,default=4)
    parser.add_argument('--reserve-gib',type=float,default=6)
    parser.add_argument('--atomic-only',action='store_true',help='retest the original local-atomic pilot only')
    a=parser.parse_args()
    a.mode='pilot'
    check(a.jobs>0 and a.reserve_gib>0 and a.out!=a.previous,'invalid output or limits')
    a.out.mkdir(exist_ok=True)
    check(not (a.out/'plan.json').exists(),'use a separate retest directory')
    lock=(a.out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    head=p.revision()
    m=read(a.m/'summary.json')
    front=Path(m['frontend']).resolve(strict=True)
    check(p.sha(front)==m['frontendDigest'],'frontend changed')
    fresh=a.m/'fresh'
    records=read(fresh/'cases.json')
    programs=corpus.corpus()
    bid,items=batch(fresh/'discovery/batch/batch-evaluation.json')
    prior=read(a.previous/'plan.json')
    check(bid==m['batchIdentity']==prior['pins']['batch'] and
          p.sha(fresh/'cases.json')==prior['pins']['cases'] and
          programs.keys()==items.keys()==records.keys(),'baseline drift')
    keys=read(a.m/'details.json')['queues']['unmatched']
    pilots=[g for g in p.groups(records,keys) if g['pilot']]
    check(pilots==[g for g in prior['groups'] if g['pilot']] and
          {g['name'] for g in pilots}==set(p.SIZES),'pilot membership drift')
    catalog=a.out/'backends'
    catalog.mkdir(exist_ok=True)
    back={}
    for name in ('control','atomic','lrsc'):
        if a.atomic_only and name=='lrsc':
            continue
        module=importlib.import_module('riscv2x86_py.l3_'+name+'_backend')
        original=((a.previous if name=='control' else a.calibration)/'backends'/name/'backend.json').resolve(strict=True)
        path=original
        if name!='control' and (catalog/name).exists():
            path=(catalog/name/'backend.json').resolve(strict=True)
        try:
            module.validate(path)
        except ValueError as exc:
            reason={'atomic':'L3_ATOMIC_BACKEND_DEPENDENCY_CHANGED',
                    'lrsc':'L3_LRSC_DEPENDENCIES_CHANGED'}.get(name)
            if reason is None or str(exc)!=reason or (catalog/name).exists():
                raise
            check(shutil.disk_usage(a.out).free>(a.reserve_gib+1)*2**30,'disk before calibration')
            print('RECALIBRATE',name,exc,flush=True)
            subprocess.run([sys.executable,'-u','-m',module.__name__,'--control-backend',
                            str(back['control']),'--output',str(catalog/name)],check=True)
            path=catalog/name/'backend.json'
            module.validate(path)
        if not (catalog/name).exists():
            (catalog/name).symlink_to(path.parent,target_is_directory=True)
        check((catalog/name/'backend.json').resolve(strict=True)==path,'backend binding')
        back[name]=path
        print('VALIDATED',name,read(path)['backendIdentity'],flush=True)
    check(p.revision()==head,'revision drift')
    pins=dict(head=head,batch=bid,cases=p.sha(fresh/'cases.json'),frontend=p.sha(front),
              backends={n:p.sha(v) for n,v in back.items()})
    def run(i,g):
        p.execute(a,g,a.out/f"{i:03d}-{g['name']}",pins,records,programs,items,front,back)
    selected=['local-atomic'] if a.atomic_only else None
    done,failed,skipped=p.run_selected(pilots,'pilot',selected,run)
    result=dict(skippedRoutes=skipped,pins=pins,accepted=done,failedGroups=failed,semanticApproval=False)
    p.save(a.out/'retest.json',result)
    print('ACCEPTED PROGRAMS',len(done),'REJECTED GROUPS',len(failed))
    if failed:
        raise SystemExit(3)


if __name__=='__main__':
    main()
