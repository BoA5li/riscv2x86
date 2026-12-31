"""Replay a frozen GMP roster through existing repository CLIs. Run in the Q checkout."""
import argparse, csv, json, os, shutil, signal, subprocess, sys, time
from pathlib import Path
from collections import Counter
from tempfile import mkdtemp

Q='e5fe6d99687716ab1e61fbb00cfd40dcb17e42b0'
ROOT=Path.cwd()
EXP=ROOT/'experiment'
HIST=ROOT.parent/'riscv2x86/experiment/results'
OLD={'shared':'phase271-gmp-shared-UVxvPU/shared-evaluation/summary-rzdc5ag9/progress.json',
     'static':'phase277-gmp-static-full-EPj4h1/static-evaluation/progress.json'}
DIGEST={'shared':'sha256:ca0308f8066fcd7bfbd5daf641e60699b7ca5bb518ed0efcff7ba94e4ca22893',
        'static':'sha256:ce4936884f04d8f4446dbc0b88a1047c1bdffd7c07e6f77d9fa98dce6ed05627'}
LEVELS=('L0','L1','L2','L3')

def check(ok,why):
    if not ok: raise ValueError(why)

def save(path,obj):
    path.write_text(json.dumps(obj,indent=2,ensure_ascii=False)+'\n')

def git():
    subprocess.run(['git','diff','--quiet','HEAD','--','experiment/*.py','pytools','runtime','catalog'],check=True)
    return subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()

def key(i):
    return i['occurrenceIdentity'],i['contextIdentity']

def members(plan,route):
    ids=[key(i) for t in plan['contexts'] for i in t['instances'] if i['route']==route]
    check(len(ids)==len(set(ids))==plan['readyCounts'][route]>0,'roster mismatch '+route)
    return set(ids)

def rows(report,route,wanted,shared):
    raw=report['instances'] if route=='shared' else [i for t in report['contexts'] for i in t['instances']]
    check(len(raw)==report['candidateCount']==len(wanted) and set(map(key,raw))==wanted,'batch membership')
    result={key(i):[i['translationOutcome']]+[shared.layer_status(i,l) if route=='shared'
               else i[l]['status'] for l in LEVELS] for i in raw}
    return result

def call(cmd,log,reserve):
    print('START',log.name,flush=True)
    with log.open('x') as f:
        p=subprocess.Popen([sys.executable,'-u',*map(str,cmd)],stdout=f,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            while p.poll() is None:
                if shutil.disk_usage(log.parent).free < reserve*2**30:
                    raise RuntimeError('disk reserve reached')
                time.sleep(2)
        finally:
            if p.poll() is None:
                os.killpg(p.pid,signal.SIGTERM)
                try: p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid,signal.SIGKILL)
                    p.wait()
    print(log.read_text(errors='replace')[-1300:],flush=True)
    return p.returncode

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--history',type=Path,default=HIST)
    parser.add_argument('--output-parent',type=Path,default=EXP/'results')
    parser.add_argument('--roster',type=Path)
    parser.add_argument('--reserve-gib',type=int,default=6)
    parser.add_argument('--check-only',action='store_true')
    args=parser.parse_args()
    check(args.reserve_gib>=1,'reserve')
    out=Path(mkdtemp(prefix='gmp-retest-',dir=args.output_parent.resolve()))
    print('OUTPUT',out,flush=True)
    shutil.copyfile(Path(__file__).resolve(),out/'runner.py')
    check(git()==Q,'expected clean Q checkout')
    os.environ.pop('RISCV2X86_RVC_COMPAT',None)
    os.environ['PYTHONPATH']=os.pathsep.join(map(str,[ROOT/'pytools',EXP,ROOT]))
    sys.path[:0]=[str(ROOT/'pytools'),str(EXP)]
    hist=args.history.resolve()
    files={k:hist/v for k,v in OLD.items()}
    for p in files.values():print('FOUND' if p.is_file() else 'MISSING',p)
    missing=[str(p) for p in files.values() if not p.is_file()]
    if missing:
        for p in sorted(hist.glob('phase*-gmp*/*evaluation/**/progress.json')):print('AVAILABLE',p)
        raise FileNotFoundError(missing)
    import prepare_gmp_evaluation as prep
    import batch_gmp_shared as sh
    import batch_gmp_static as st
    for r,path in files.items():
        check(prep.d.snapshot(path)['digest']==DIGEST[r],r+' historical file digest differs')
    old={r:prep.frozen_input(files[r],mod.SCHEMA,'batchResultIdentity')[1]
         for r,mod in [('shared',sh),('static',st)]}
    a,b=old['shared']['settings'],old['static']['settings']
    roster=args.roster or Path(a['roster']['path'])
    ref,plan=prep.frozen_input(roster,prep.PLAN,'rosterIdentity')
    check(ref==a['roster']==b['roster'],'different historical rosters')
    check(set(plan['readyCounts'])==set(OLD),'unexpected routes')
    print('ROSTER',roster,plan['rosterIdentity'],plan['readyCounts'],'contexts',len(plan['contexts']))
    prep.d.verify_snapshots([plan['campaign'],plan['archiveOrigins'],plan['staticCoverage'],
                            a['caseProfile'],b['qemu']]+[t['bindingBundle'] for t in plan['contexts']])
    sh.cases_from(a['caseProfile']['path'],a['testEntry'])
    seeds=[int(c['environmentOverrides']['GMP_CHECK_RANDOMIZE']) for c in b['cases']]
    check(st.static_cases(seeds)==b['cases'],'static case profile changed')
    check(Path(b['runtimePrefix']).is_dir(),'runtime prefix missing')
    install=prep.resolve_install_dir(None)
    opts={'shared':['--test-entry',a['testEntry'],'--case-profile',a['caseProfile']['path']],
          'static':['--qemu',b['qemu']['path'],'--runtime-prefix',b['runtimePrefix'],
                    '--timeout-seconds',b['timeoutSeconds']]+[v for seed in seeds for v in ('--seed',seed)]}
    if a.get('l3Registry'):
        prep.d.verify_snapshot(a['l3Registry'])
        opts['shared']+=['--l3-registry',a['l3Registry']['path']]
    check(len({t['contextIdentity'] for t in plan['contexts']})==len(plan['contexts']),'duplicate context')
    before={r:rows(old[r],r,members(plan,r),sh) for r in OLD}
    report=dict(head=Q,roster=ref,identity=plan['rosterIdentity'],ready=plan['readyCounts'],
        contexts=len(plan['contexts']),excluded=len(plan['excluded']),ghidra=str(install),
        history={r:old[r]['batchResultIdentity'] for r in OLD},options=opts,routes={})
    save(out/'summary.json',report)
    print('PREFLIGHT OK',opts,'free GiB',round(shutil.disk_usage(out).free/2**30,2),flush=True)
    if args.check_only:return 0
    status=0
    for route,mod in [('shared',sh),('static',st)]:
        start=time.monotonic()
        try:
            check(shutil.disk_usage(out).free>(args.reserve_gib+1)*2**30,'disk reserve')
            trans=out/(route+'-translation')
            cmd=[EXP/'prepare_gmp_evaluation.py','translate','--roster',roster,'--route',route,
                 '--ghidra-install-dir',install,'--output',trans]
            check(call(cmd,out/(route+'-translation.log'),args.reserve_gib)==0,'translation failed')
            progress,=trans.glob('summary-*/progress.json')
            trref,tr=prep.frozen_input(progress,prep.RUN,'translationBatchIdentity')
            check(tr['roster']==ref and tr['selectedRoute']==route and
                  tr['selectedContextCount']==tr['recordedContextCount']>0,'incomplete translation')
            check({t['task']['contextIdentity'] for t in tr['contexts']}==
                  {cid for _,cid in before[route]},'translation context mismatch')
            print('TRANSLATED',route,tr['translationOutcomeCountsByRoute'][route],flush=True)
            dest=out/(route+'-evaluation')
            cmd=[EXP/('batch_gmp_'+route+'.py'),'--roster',roster,'--translation-progress',progress,
                 '--output',dest,*opts[route]]
            rc=call(cmd,out/(route+'-evaluation.log'),args.reserve_gib)
            check(rc in (0,3),'formal evaluation failed')
            path,=dest.glob('summary-*/progress.json' if route=='shared' else 'progress.json')
            _,new=prep.frozen_input(path,mod.SCHEMA,'batchResultIdentity')
            check(new['settings']['roster']==ref and
                  (new if route=='shared' else new['settings'])['translationProgress']==trref,'binding drift')
            after=rows(new,route,members(plan,route),sh)
            labels=('translation',*LEVELS)
            with (out/(route+'-comparison.csv')).open('x',newline='') as f:
                w=csv.writer(f)
                w.writerow(['occurrence','context']+[s+l for s in ('old_','new_') for l in labels])
                for k in sorted(after):w.writerow([*k,*before[route][k],*after[k]])
            delta={label:dict(Counter(str(before[route][k][i])+' -> '+str(v[i])
                                  for k,v in after.items())) for i,label in enumerate(labels)}
            check(git()==Q,'revision drift')
            report['routes'][route]=dict(rc=rc,seconds=round(time.monotonic()-start,1),
                progress=str(path),identity=new['batchResultIdentity'],transitions=delta,
                failedTranslations=tr['failedContextCount'],contexts=new['contextStatusCounts'])
            if rc or tr['failedContextCount'] or any(v[0]=='not_scheduled' for v in after.values()):
                status=max(status,3)
        except Exception as exc:
            report['routes'][route]={'error':repr(exc)}
            status=4
        save(out/'summary.json',report)
        print(route,json.dumps(report['routes'][route]),flush=True)
        if shutil.disk_usage(out).free <= args.reserve_gib*2**30: return 4
    return status

if __name__=='__main__':
    raise SystemExit(main())
