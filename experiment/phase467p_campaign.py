"""Review archived L3 results and dispatch independent, resumable closed-program groups."""
import argparse
from collections import Counter, defaultdict, deque
import fcntl
import importlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import phase467l_evidence as old
from phase467l_evidence import read, check, corpus
from phase467_step7 import save, sha

SIZES = {'control':4, 'projection':4, 'local-atomic':8, 'local-lrsc':4}


def route(rec):
    kinds = set(rec['plan']['routes'].values())
    check(len(kinds)==1 and kinds <= SIZES.keys(), 'unsupported route combination')
    return next(iter(kinds))


def groups(records, keys):
    batches = []
    for name, size in SIZES.items():
        buckets = defaultdict(deque)
        for key in sorted(keys):
            rec = records[key]
            if route(rec) != name:
                continue
            signature = tuple(sorted((tuple(row.get('ops', [])), tuple(row['declared']))
                              for row in rec['fragments'].values() if row['eligibility']=='eligible'))
            buckets[signature].append(key)
        order = sorted(buckets, key=lambda s:(len(s),s))
        if len(order)>1:
            order.insert(1, order.pop())
        queue = []
        while any(buckets.values()):
            queue.extend(buckets[s].popleft() for s in order if buckets[s])
        for i in range(0,len(queue),size):
            batches.append(dict(name=name, pilot=i==0, keys=queue[i:i+size]))
    check(sorted(k for b in batches for k in b['keys'])==sorted(keys), 'queue drift')
    return sorted(batches, key=lambda b:not b['pilot'])


def validate_summary(doc, keys, records, src, name):
    check(doc['allPassed'] is True and doc['planOnly'] is False and not doc['errors']
          and doc['statusCounts']=={'verified':len(keys)}
          and doc['aggregateCoverage']=={'discovery':'verified',name:'verified'}
          and doc['propertyAcceptance']['declared']==doc['propertyAcceptance']['accepted']
          and not doc['propertyAcceptance']['pending']
          and not doc['propertyAcceptance']['unknownDemandCases'], 'incomplete acceptance')
    check(set(doc['cases'])==set(keys), 'membership')
    for k in keys:
        r = doc['cases'][k]
        p = src/(k+'.c')
        check(r['status']=='verified' and Path(r['source']).resolve()==p
              and r['sourceDigest']=='sha256:'+sha(p)
              and r['routes']==records[k]['plan']['routes'], k+' source or route drift')


def review(a, records, programs, back, fresh_items):
    from riscv2x86_py import l3_local_dispatch as d
    queues = read(a.m/'details.json')['queues']
    history, warnings = old.receipts(a.run, programs, records)
    check(history==set(queues['receipt_review']), 'receipt membership')
    hits = read(a.legacy/'details.json')['hits']
    check(set(hits)==set(queues['batch_review']), 'historical batch membership')
    sources = defaultdict(list)
    for k, rows in hits.items():
        for row in rows:
            sources[k].append((Path(row['path']),row['batch'],row['evaluation'],None))
    root = a.run/'groups'/old.G
    for name,num,keys in old.runner.grouped(read(a.run.parent/'03-target-manifest.json')['cases']):
        group = root/f'{name}-{num:02d}'
        r = read(group/'accepted.json')
        folder = group/r['attempt']/'result'
        summary = read(folder/'summary.json')
        for k in keys:
            sources[k].append((folder/name/'batch',summary['cases'][k]['batchIdentity'],
                              None, r['pins'][-1]))
    report = {}
    for k, rows in sorted(sources.items()):
        name = route(records[k])
        path = back[d.LOCAL.get(name,name)]
        expected = demand(a.m, fresh_items[k], programs[k][0], records[k])
        errors = []
        for folder,bid,eid,pin in rows:
            try:
                actual, items = old.batch(folder/'batch-evaluation.json')
                check(actual==bid and (eid is None or items[k]['evaluationIdentity']==eid), 'identity drift')
                raw, req, src = old.result(folder,items[k],programs[k][0])
                check(pin is None or pin==sha(path), 'backend digest changed')
                opts = dict(region=name,backend=path,pin=d.digest(path)) if name=='control' else {}
                members, routes = d.inspect(folder.parent,items[k],src,True,**opts)
                check(members==expected and routes==records[k]['plan']['routes'], 'demand or route drift')
                report[k] = dict(status='historical_replay_ok',batch=bid,path=str(folder),
                                 evaluation=items[k]['evaluationIdentity'])
                break
            except Exception as exc:
                errors.append(repr(exc)[:300])
        else:
            report[k] = dict(status='retest',errors=errors)
        print(k,report[k]['status'],flush=True)
    return dict(results=report, dependencyWarnings=warnings, semanticApproval=False,
                counts=dict(Counter(r['status'] for r in report.values())))


def demand(m, item, data, rec):
    from riscv2x86_py import l3_local_dispatch as d
    folder = m/'fresh/discovery'
    _,_,src = old.result(folder/'batch',item,data)
    members,routes = d.inspect(folder,item,src,False)
    check(routes==rec['plan']['routes'], 'fresh route drift')
    return d.configured_members(members,routes)


BASE = '8733189fc072d3c23d524040879fc88e1a0470e8'
ALLOWED = {'experiment/phase467p_campaign.py','pytools/tests/test_phase467p_campaign.py'}


def compatible_pins(saved, current):
    if saved == current:
        return
    check(saved.get('head')==BASE and dict(saved,head=current['head'])==current,
          'plan or receipt dependency drift')
    subprocess.run(['git','merge-base','--is-ancestor',BASE,current['head']],check=True)
    files = subprocess.check_output(['git','diff','--name-only','--no-renames',
                                     BASE,current['head']],text=True).splitlines()
    check(set(files)<=ALLOWED,'production or unrelated changes since original campaign')


class Blocked(Exception):
    """Only a completed dispatcher rejection may be isolated."""


def rejection(attempt, keys, name):
    doc = read(attempt/'result/summary.json')
    check(doc['planOnly'] is False and doc['allPassed'] is False
          and set(doc['cases'])==set(keys)
          and doc['aggregateCoverage'].get('discovery')=='verified'
          and doc['aggregateCoverage'].get(name)=='rejected'
          and set(doc['errors'])=={name}, 'unexpected dispatcher failure')
    blocked = {k:r.get('error') for k,r in doc['cases'].items() if r['status']=='blocked'}
    check(blocked and all(r['status'] in ('verified','blocked') for r in doc['cases'].values())
          and doc['statusCounts']==dict(Counter(r['status'] for r in doc['cases'].values())),
          'inconsistent blocked batch')
    return dict(attempt=str(attempt),blocked=blocked,errors=doc['errors'])


def run_selected(expected, mode, routes, run):
    done, failures, skipped = [], [], []
    for i,g in enumerate(expected):
        if mode=='pilot' and not g['pilot']:
            continue
        if routes and g['name'] not in routes:
            skipped.append(g['name'])
            continue
        try:
            run(i,g)
        except Blocked as exc:
            if mode=='audit':
                raise
            failures.append(dict(index=i,group=g,detail=exc.args[0]))
            print('BLOCKED',i,g['name'],exc.args[0],flush=True)
        else:
            done.extend(g['keys'])
    return done,failures,skipped


def execute(a, group, folder, pins, records, programs, items, front, back):
    from riscv2x86_py import l3_local_dispatch as d
    keys, name = group['keys'],group['name']
    folder.mkdir(exist_ok=True)
    receipt = folder/'accepted.json'
    if receipt.exists():
        r = read(receipt)
        attempt = (folder/r['attempt']).resolve(strict=True)
        compatible_pins(r['pins'],pins)
        check(attempt.parent==folder and r['group']==group
              and r['summary']==sha(attempt/'result/summary.json'), 'receipt drift')
    else:
        check(a.mode!='audit' and (a.mode=='pilot')==group['pilot'], 'missing prior acceptance')
        reserve = int(a.reserve_gib*2**30)
        check(shutil.disk_usage(folder).free > reserve+2**30,'low disk before batch')
        attempt = Path(tempfile.mkdtemp(prefix='attempt-',dir=folder))
        src = attempt/'input'
        src.mkdir()
        for k in keys:
            (src/(k+'.c')).write_bytes(programs[k][0])
        cmd = [sys.executable,'-u','-c','from riscv2x86_py.l3_local_dispatch import main; raise SystemExit(main())',
               '--input',str(src),'--frontend',str(front),'--backends',str(a.out/'backends'),
               '--output-directory',str(attempt/'result'),'--jobs',str(a.jobs),
               '--closed-program','--timeout-seconds','600']
        save(attempt/'invocation.json',dict(cmd=cmd,pins=pins,group=group))
        print('START',name,keys,attempt,flush=True)
        start = time.monotonic()
        with (attempt/'dispatch.log').open('w') as log:
            proc = subprocess.Popen(cmd,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                while proc.poll() is None:
                    check(shutil.disk_usage(folder).free>reserve,'disk reserve reached')
                    time.sleep(2)
            finally:
                if proc.poll() is None:
                    import os, signal
                    os.killpg(proc.pid,signal.SIGTERM)
                    proc.wait()
        if proc.returncode==3:
            failure = rejection(attempt,keys,name)
            check(revision()==pins['head'] and sha(front)==pins['frontend'] and
                  all(sha(v)==pins['backends'][k] for k,v in back.items()),'dependency drift')
            save(attempt/'rejection.json',failure)
            raise Blocked(failure)
        check(proc.returncode==0,attempt/'dispatch.log')
        r = dict(attempt=attempt.name,pins=pins,group=group,seconds=round(time.monotonic()-start,1),
                 summary=sha(attempt/'result/summary.json'))
    doc = read(attempt/'result/summary.json')
    validate_summary(doc,keys,records,attempt/'input',name)
    b = attempt/'result'/name/'batch'
    bid, rows = old.batch(b/'batch-evaluation.json')
    check(set(rows)==set(keys),'batch membership')
    backend = back[d.LOCAL.get(name,name)]
    check(read(attempt/'result/plan.json')['backendDigests'][name]==d.digest(backend)
          and sha(backend)==pins['backends'][d.LOCAL.get(name,name)],'backend drift')
    for k in keys:
        data = programs[k][0]
        _,_,src = old.result(b,rows[k],data)
        check(src==attempt/'input'/(k+'.c') and doc['cases'][k]['batchIdentity']==bid,'input binding')
        expected = demand(a.m,items[k],data,records[k])
        observed = doc['cases'][k]['members']
        # Dispatch retains discovery members and reports supplementary access checks separately.
        if name=='control':
            check(len(observed)==1 and set(observed)==set(expected),'control membership')
        else:
            check(json.loads(json.dumps(expected))==observed,'member drift')
        opts = dict(region=name,backend=backend,pin=d.digest(backend)) if name=='control' else {}
        actual,routes = d.inspect(b.parent,rows[k],src,True,**opts)
        check(actual==expected and routes==records[k]['plan']['routes'],'execution drift')
    check(sha(front)==pins['frontend'] and revision()==pins['head'],'implementation drift')
    if not receipt.exists():
        save(receipt,r)
    print('ACCEPTED',name,len(keys),r['seconds'],flush=True)


def revision():
    subprocess.run(['git','diff','--quiet','HEAD','--','pytools','runtime','catalog','experiment/*.py'],check=True)
    return subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('mode',choices=['review','pilot','continue','audit'])
    for n in ('m','legacy','run','calibration','out'):
        ap.add_argument('--'+n,type=lambda s:Path(s).resolve(),required=True)
    ap.add_argument('--closed-program',action='store_true',
                    help='Declare private ordinary WB memory and trusted libc without async observers')
    ap.add_argument('--route',choices=list(SIZES),action='append',help='restrict pilot only, repeatable')
    ap.add_argument('--jobs',type=int,default=4)
    ap.add_argument('--reserve-gib',type=float,default=6)
    a = ap.parse_args()
    check(a.mode not in ('pilot','continue') or a.closed_program,'explicit --closed-program required')
    check(not a.route or a.mode=='pilot','route filter restricted to pilot')
    check(a.jobs>0 and a.reserve_gib>0,'limits')
    a.out.mkdir(exist_ok=True)
    lock = (a.out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    head = revision()
    m = read(a.m/'summary.json')
    subprocess.run(['git','diff','--quiet',m['commit'],'HEAD','--','pytools/riscv2x86_py',
                    'runtime','catalog','experiment/corpus'],check=True)
    front = Path(m['frontend']).resolve(strict=True)
    check(sha(front)==m['frontendDigest'],'frontend drift')
    catalog = a.out/'backends'
    catalog.mkdir(exist_ok=True)
    back = {}
    for name in ('control','atomic','lrsc'):
        path = ((a.run if name=='control' else a.calibration)/'backends'/name/'backend.json').resolve(strict=True)
        importlib.import_module('riscv2x86_py.l3_'+name+'_backend').validate(path)
        link = catalog/name
        if not link.is_symlink() and not link.exists():
            link.symlink_to(path.parent,target_is_directory=True)
        check((link/'backend.json').resolve(strict=True)==path,'backend path drift')
        back[name]=path
    programs = corpus.corpus()
    fresh = a.m/'fresh'
    records = read(fresh/'cases.json')
    bid,items = old.batch(fresh/'discovery/batch/batch-evaluation.json')
    check(bid==m['batchIdentity'] and items.keys()==records.keys()==programs.keys(),'fresh membership')
    pins = dict(head=head,frontend=sha(front),batch=bid,cases=sha(fresh/'cases.json'),
                backends={n:sha(p) for n,p in back.items()})
    queues = read(a.m/'details.json')['queues']
    candidates = {k for k,r in records.items() if r['stage']=='route_candidate'}
    unmatched = queues['unmatched']
    archived = queues['receipt_review']+queues['batch_review']
    check(sorted(unmatched+archived)==sorted(candidates),'candidate partition')
    plan_file = a.out/'plan.json'
    if a.mode=='review':
        check(not plan_file.exists(),'use a new output directory for another review')
        report = review(a,records,programs,back,items)
        check(set(report['results'])==set(archived),'review membership')
        save(a.out/'review.json',report)
        redo = [k for k,r in report['results'].items() if r['status']=='retest']
        batches = groups(records,unmatched)
        for g in groups(records,redo):
            g['pilot']=False
            batches.append(g)
        plan = dict(pins=pins,groups=batches,review=sha(a.out/'review.json'))
        save(plan_file,plan)
        print('REVIEW',report['counts'],'unmatched',len(unmatched),'retest',len(redo))
        print('PILOT',[g for g in batches if g['pilot']])
        return
    plan = read(plan_file)
    compatible_pins(plan['pins'],pins)
    check(sha(a.out/'review.json')==plan['review'],'plan drift')
    report = read(a.out/'review.json')
    redo = [k for k,r in report['results'].items() if r['status']=='retest']
    expected = groups(records,unmatched)+[dict(g,pilot=False) for g in groups(records,redo)]
    check(plan['groups']==expected,'queue drift')
    def run(i,g):
        execute(a,g,a.out/f"{i:03d}-{g['name']}",pins,records,programs,items,front,back)
    done,failed,skipped = run_selected(expected,a.mode,a.route,run)
    summary = dict(mode=a.mode,head=head,failedGroups=failed,skippedRoutes=skipped,
                   selectedPassed=not failed,programs=len(records),candidatePrograms=len(candidates),
                   currentAccepted=len(done),currentKeys=done,historicalReview=report['counts'],
                   remainingScheduled=len(unmatched)+len(redo)-len(done),
                   otherStages=dict(Counter(r['stage'] for k,r in records.items() if k not in candidates)),
                   semanticApproval=False)
    label = a.mode+('-'+'-'.join(sorted(set(a.route))) if a.route else '')
    save(a.out/(label+'.json'),summary)
    print('SELECTED',label,'SKIPPED',skipped,'FAILED GROUPS',len(failed),flush=True)
    print('CURRENT ACCEPTED',len(done),'REMAINING SCHEDULED',summary['remainingScheduled'])
    if failed:
        raise SystemExit(3)


if __name__=='__main__':
    main()
