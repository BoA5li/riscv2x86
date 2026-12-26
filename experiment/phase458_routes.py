"""Read-only discovery and common mechanism replay. Never dispatch guests."""
import argparse
import json
from pathlib import Path
from phase454_l3 import check, demands, read, rows
from riscv2x86_py import l3_discovery as discovery, l3_mechanism_selection as routes
from riscv2x86_py.l3_intent_refusal import RouteUnavailable
from riscv2x86_py.l3_trace_support import digest

# Names for a hypothetical planning query, never registered as backends.
FAMILIES = {'memory','control','scalar-program','fence','atomic','lrsc','joint'}


def props(row):
    return sorted((p['propertyId'],p['dimension'],p['unit']) for p in row['requiredProperties'])


def inspect(request, expected, capabilities):
    items = request['candidates']
    functions = items[0]['compilerFunctions']
    check(all(x['compilerFunctions']==functions for x in items),'Mixed compiler snapshots')
    findings = [x['finding'] for x in items]
    ids = [x['fragment']['id'] for x in findings]
    check(len(ids)==len(set(ids)) and set(ids)==set(expected),'Fragment set mismatch')
    details = []
    for f in findings:
        fid=f['fragment']['id']
        row=expected[fid]
        ob=discovery.analyze(f,functions)
        sync=ob.get('synchronizationObligations',{})
        details.append(dict(fragment=fid,kind=f['l2SemanticProfile']['patternKind'],
            status=row['eligibilityStatus'],properties=props(row),
            projection=(ob.get('logicalProjection') or {}).get('domain'),
            sidecar='l2AuthoritySidecar' in f['approvalArtifact'],
            syncRequirements=sync.get('requiredSubproperties',[]),syncReasons=sync.get('reasonCodes',[])))
    reasons=[]
    mechanism=None
    try:
        plan,mechanism=routes.plan(findings,functions,capabilities)
    except RouteUnavailable as exc:
        plan=exc.plan
        reasons.append(str(exc).split(':{')[0])
    except (ValueError,KeyError,TypeError,IndexError,OSError) as exc:
        plan=None
        reasons.append(type(exc).__name__+':'+str(exc)[:300])
    if plan:
        check([m['fragmentId'] for m in plan['members']]==ids,'Plan member mismatch')
        for d,m in zip(details,plan['members']):
            ob=m['obligations']
            check(ob['fragmentId']==d['fragment'] and set(d['properties'])<=set(props(ob)),
                  'Route erased a property: '+d['fragment'])
            d.update(candidate=m['mechanism'],candidateStatus=m['status'],blockers=m['reasonCodes'])
    if mechanism:
        response=routes.produce(request,capabilities)
        check(response['requestIdentity']==request['requestIdentity'],'Request identity mismatch')
        profiles=response['profiles']
        check(len(profiles)==len(ids) and {p['fragmentId'] for p in profiles}==set(ids),'Producer members')
        for p in profiles:
            fid=p['fragmentId']
            if p['complete'] is not True or not set(props(expected[fid]))<=set(props(p)):
                reasons.append('Producer incomplete or lost property: '+fid)
        for refusal in response.get('dispositions',[]):
            reasons.extend(refusal['reasonCodes'] or ['Producer declined'])
    return dict(candidate=mechanism,blockers=reasons,fragments=details,
                intentReady=bool(mechanism and not reasons),executionClaimed=False)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pilot',type=Path)
    parser.add_argument('--selections',type=Path)
    args=parser.parse_args()
    root=args.pilot.resolve()
    audit=read(root/'audit.json')
    batch=read(root/'batch/batch-evaluation.json')
    check(audit['defaultBatch']==batch['batchIdentity'] and not audit['errors']
          and not audit['classificationGaps'],'Incomplete discovery')
    capabilities=routes.load(args.selections) if args.selections else FAMILIES
    wanted={}
    for k,r in rows(batch).items():
        if r['programValidationLevels']['L3']=='verified':
            continue
        req=demands(root,r)
        if any(x['eligibilityStatus']=='eligible' for x in req):
            wanted[k]={x['fragmentId']:x for x in req}
            check(len(wanted[k])==len(req),'Duplicate fragment')
    check(wanted and sorted(wanted)==sorted(audit['requiresExecution']),'Demand inventory mismatch')
    index={fid:k for k,group in wanted.items() for fid in group}
    check(len(index)==sum(map(len,wanted.values())),'Duplicate source fragment')
    results={}
    for path in sorted(root.rglob('*.l3-intent-production.json')):
        if path.relative_to(root).parts[0]=='configured':
            continue
        data=read(path)
        request=data.get('request') or {}
        keys={index.get(x['finding']['fragment']['id']) for x in request.get('candidates',[])}
        if not keys-{None}:
            continue
        check(len(keys)==1,'Mixed request')
        k=keys.pop()
        check(k not in results and request['sourceDigest']==digest(root/'input'/(k+'.c')),k+' source or duplicate')
        replay=discovery.produce(request)
        check(replay==data['response'],k+' discovery drift')
        for profile in replay['profiles']:
            row=wanted[k][profile['fragmentId']]
            check(props(profile)==props(row) and profile['complete'] is True,k+' property mismatch')
        results[k]=inspect(request,wanted[k],capabilities)
        print(k,json.dumps(results[k],ensure_ascii=False),flush=True)
    check(results.keys()==wanted.keys(),'Missing transcripts '+str(sorted(wanted.keys()-results.keys())))
    print(json.dumps(dict(batch=batch['batchIdentity'],cases=len(results),
        eligible=sum(x['eligibilityStatus']=='eligible' for g in wanted.values() for x in g.values()),
        validatedSelection=bool(args.selections),intentReady=sorted(k for k,v in results.items() if v['intentReady']),
        blocked=sorted(k for k,v in results.items() if not v['intentReady']),executions=0),indent=2))


if __name__=='__main__':
    main()
