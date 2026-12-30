"""Read Phase467Q evidence from the original Q checkout. No provider execution."""
import argparse
import csv
import fcntl
import json
import math
from collections import Counter
from pathlib import Path

import phase467q_campaign as q
from phase467l_evidence import bounded, check, read, corpus, batch
from phase467_step7 import sha

Q = 'e5fe6d99687716ab1e61fbb00cfd40dcb17e42b0'


def partition(records, bounded_cases, queues):
    groups = {}
    check(set(bounded_cases) <= records.keys(), 'foreign bounded case')
    for key, rec in records.items():
        stage = rec['stage']
        if key in bounded_cases:
            check(stage in ('inspection_blocked', 'prerequisite'), key+' bounded overlap')
            stage = 'bounded_reference_only'
        check(stage in ('route_candidate', 'prerequisite', 'bounded_reference_only',
                        'no_local_demand'), key+' unexpected stage')
        groups[key] = stage
    check(sorted(k for keys in queues.values() for k in keys) == sorted(records), 'queue partition')
    for name, keys in queues.items():
        stage = 'route_candidate' if name in ('receipt_review','batch_review','unmatched') else name
        check(all(groups[k] == stage for k in keys), 'queue drift '+name)
    return groups


def reconcile(plan, run, audit, candidates):
    check(run == audit and plan['pins'] == audit['pins'] and plan['closedProgram'] is True,
          'run/audit drift')
    check(audit['pending'] == [] and audit['blockedGroups'] == []
          and audit['pausedForDisk'] is False and audit['semanticApproval'] is False, 'unfinished')
    check(audit['replayed'] == plan['reuse']['keys'] and
          sorted(audit['accepted'] + audit['replayed']) == sorted(candidates), 'candidate partition')
    check([k for g in plan['groups'] for k in g['keys']] == audit['accepted'], 'schedule drift')


def screen(row):
    findings = []
    if row['eligibility'] != 'not_applicable' or row.get('route'):
        findings.append('eligibility_or_route')
    for field in ('declared','flags','hints','missingHints','extraDeclarations'):
        if row[field]:
            findings.append(field)
    if not row['ops'] or row['ops'] != row['manifestOps']:
        findings.append('opcode_inventory')
    return findings


def table(folder, name, header, rows):
    with (folder/(name+'.csv')).open('x', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f)
        w.writerow(header.split())
        w.writerows(rows)


def verify(a, programs, records, plan, audit, ms):
    fresh = a.m/'fresh'
    front = Path(ms['frontend']).resolve(strict=True)
    bid, items = batch(fresh/'discovery/batch/batch-evaluation.json')
    check(bid == ms['batchIdentity'] and sha(front) == ms['frontendDigest'], 'M provenance')
    from riscv2x86_py import l3_local_dispatch as dispatch
    for key, rec in records.items():
        if rec['stage'] == 'no_local_demand':
            members, routes = dispatch.inspect(fresh/'discovery',items[key],
                                                 fresh/'input'/(key+'.c'),False)
            check(not routes and members.keys()==rec['fragments'].keys(),
                  key+' demand changed')
    a.action = a.mode = 'audit'
    back = q.backends(a)
    pins = dict(head=Q, batch=bid, cases=sha(fresh/'cases.json'), frontend=sha(front),
                backends={n:sha(v) for n,v in back.items()})
    check(pins == plan['pins'], 'Q dependencies')
    reuse = q.replay(a, records, items, programs, pins, back)
    check(reuse == plan['reuse'] and q.schedule(records,reuse['keys']) == plan['groups'], 'Q plan')
    check(q.inventory(records,audit['accepted']) == plan['scheduled'], 'scheduled counts')
    all_keys = audit['accepted'] + audit['replayed']
    check(q.inventory(records,all_keys) == plan['candidates'] == audit['acceptedInventory'], 'inventory')
    times, batches, provenance = Counter(), Counter(), {}
    for i,g in enumerate(plan['groups']):
        name = g['name']
        folder = a.out/f'{i:03d}-{name}'
        receipt = read(folder/'accepted.json')
        attempt = (folder/receipt['attempt']).resolve(strict=True)
        check(attempt.parent == folder and receipt['pins'] == pins and receipt['group']==g,
              folder.name+' receipt')
        inv = read(attempt/'invocation.json')
        check(inv['pins']==pins and inv['group']==g and '--closed-program' in inv['cmd'],
              folder.name+' invocation')
        seconds = receipt['seconds']
        check(type(seconds) in (float,int) and math.isfinite(seconds) and seconds>0,'duration')
        q.p.execute(a,g,folder,pins,records,programs,items,front,back)
        times[name] += seconds
        batches[name] += 1
        provenance[folder.name] = dict(receipt=sha(folder/'accepted.json'),
            invocation=sha(attempt/'invocation.json'), seconds=seconds, keys=g['keys'])
    return times,batches,provenance


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for field in ('m','k','p4','out','report'):
        ap.add_argument('--'+field,type=Path,required=True)
    a = ap.parse_args()
    from phase467h_prerequisites import audit as audit_m
    from riscv2x86_py.l3_intent_requirements import parse_l3_requirement_manifest
    for field in ('m','k','p4','out'):
        setattr(a,field,getattr(a,field).resolve(strict=True))
    check(q.p.revision()==Q,'run from original clean Q checkout')
    check(not a.report.exists() and all(not a.report.resolve().is_relative_to(d)
          for d in (a.m,a.k,a.p4,a.out)), 'use new separate report directory')
    lock = (a.out/'lock').open('r')
    fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
    fresh = a.m/'fresh'
    paths = [a.out/(n+'.json') for n in ('plan','run','audit')] + [
        a.m/'summary.json',a.m/'details.json',fresh/'cases.json',fresh/'summary.json',
        a.k/'summary.json',a.p4/'retest.json']
    hashes = {str(p):sha(p) for p in paths}
    plan,run,audit,ms,details,records = map(read,paths[:6])
    programs = corpus.corpus()
    h, prereqs = audit_m(fresh,fresh/'discovery',programs,parse_l3_requirement_manifest)
    check(h['eligibility']==ms['eligibility'] and h['batchIdentity']==ms['batchIdentity']
          and Counter(v['stage'] for v in records.values())==ms['stages'],'discovery drift')
    check(all(row['ops']==row['manifestOps'] for v in records.values()
              for row in v['fragments'].values()), 'source/manifest opcode drift')
    b = bounded(a.k,programs)
    groups = partition(records,b,details['queues'])
    cand = {k for k,v in groups.items() if v=='route_candidate'}
    reconcile(plan,run,audit,cand)
    check(ms['routes']==plan['candidates']['fragments'] and
          ms['queues']=={g:len(v) for g,v in details['queues'].items()}, 'M inventory')
    times,batches,receipts = verify(a,programs,records,plan,audit,ms)
    diagnostics = {k:s for s,keys in h['preflightDiagnostics'].items() for k in keys}
    blockers = {k:s for s,keys in h['programGroups'].items() for k in keys}
    cases,probes,review,gap = [],[],[],[]
    cross,causes,ops = Counter(),Counter(),Counter()
    for key,g in sorted(groups.items()):
        rec = records[key]
        check(not rec['extraLocations'], key+' extra locations')
        method = ('P4_replayed' if key in audit['replayed'] else 'Q_fresh' if key in cand
                  else 'K_historical' if key in b else 'M_discovery')
        reason = blockers.get(key,'')
        if g=='prerequisite':
            check(key in prereqs and reason,key+' missing diagnostic')
            causes[reason] += 1
        if g=='no_local_demand':
            check(rec['plan']['routes']=={},key+' unexpected routes')
        cases.append([key,g,method,rec['stage'],len(rec['fragments']),reason,
                      diagnostics.get(key,''),'|'.join(rec['reasons']),b.get(key,{}).get('kind','')])
        for loc,row in rec['fragments'].items():
            e = row['eligibility']
            cross[g,e] += 1
            if e=='eligible' and key not in cand:
                gap.append([key,loc,g])
            if key in cand:
                check(rec['plan']['routes'].get(loc)==row.get('route'),key+' route drift')
            findings = []
            if g=='no_local_demand':
                findings = screen(row)
                ops.update(row['ops'])
            probes.append([key,loc,g,e,row.get('route',''),' '.join(row['ops']),
                           '|'.join(row['declared']),'|'.join(row['hints']),'|'.join(findings)])
            if g in ('prerequisite','no_local_demand'):
                review.append([key,loc,g,reason,diagnostics.get(key,''),'|'.join(findings),
                               row['context'],'',''])
    check(len(probes)==ms['probes'] and len(cases)==ms['programs'],'denominators')
    check(q.p.revision()==Q and all(sha(p)==hashes[str(p)] for p in paths),'inputs changed')
    report = dict(commit=Q,corpus=corpus.PIN,programs=Counter(groups.values()),
        discoveryStages=ms['stages'],eligibility=h['eligibility'],probes=len(probes),
        probeCrossTab={g:{e:cross[g,e] for e in h['eligibility']} for g in sorted(set(groups.values()))},
        eligibleOutsideOrdinary=gap,ordinary=audit['acceptedInventory'],fresh=len(audit['accepted']),
        replayed=len(audit['replayed']),historicalBounded=b,blockerGroups=causes,
        noDemandOps=ops,noDemandFlags=[r[:2]+[r[-1]] for r in probes if r[-1]],
        batches=batches,seconds={k:round(v,1) for k,v in times.items()},
        totalBatchSeconds=round(sum(times.values()),1),manualReviewComplete=False,semanticApproval=False)
    a.report.mkdir(parents=True,exist_ok=False)
    table(a.report,'programs','case group evidence stage probes discoveryGroup diagnostic codes bounded',cases)
    table(a.report,'probes','case location group eligibility route ops declared hints reviewFlags',probes)
    table(a.report,'review','case location group discoveryGroup diagnostic flags source decision rationale',review)
    corpus.save(a.report/'sources.json',dict(hashes=hashes,receipts=receipts,pins=plan['pins']))
    corpus.save(a.report/'summary.json',report)
    print(json.dumps(report,indent=2))
    print('EVIDENCE TABLES CHECKED',a.report)


if __name__=='__main__':
    main()
