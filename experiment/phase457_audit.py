"""Read-only replay of the Phase454 pilot, with independent geometry expectations."""
from pathlib import Path
import argparse
from phase454_l3 import PILOT, check, demands, read, rows
from riscv2x86_py.l3_discovery import produce, analyze


def audit(root):
    batch = read(root/'batch/batch-evaluation.json')
    report = read(root/'audit.json')
    cases = rows(batch)
    check(set(cases) == {f'case_{i:03}' for i in PILOT}, 'Expected the 19-case pilot')
    check(report['defaultBatch'] == batch['batchIdentity'] and report['coverage']==batch['l3Coverage']
          and not report['errors'] and not report['classificationGaps'], 'Pilot audit incomplete')
    coverage = batch['l3Coverage']
    check(coverage['recognizedFragmentCount']==28 and coverage['counts']['intentClassification']==28
          and coverage['counts']['boundedFenceIntentVerified']==5
          and not coverage['coverageErrorCases'], 'Classification or fence regression')
    expected = {
        'case_046': [('private-frame',16,(('store',0,4),('load',0,4)))],
        'case_161': [('declared-array',4,(('load',2,2),))],
        'case_173': [('declared-array',16,(('store',8,8),))],
        'case_175': [('declared-array',16,(('store',0,8),)),('declared-array',8,(('store',0,4),))]}
    controls = {'case_013','case_037'}
    seen = {}
    for key in sorted(set(expected) | controls):
        required = demands(root,cases[key])
        prop = 'control.fragment-events' if key in controls else 'memory.fragment-access'
        ids = set()
        for req in required:
            if req['eligibilityStatus']=='not_applicable':
                continue
            check(req['eligibilityStatus']=='eligible' and
                  [p['propertyId'] for p in req['requiredProperties']]==[prop], key+' property mismatch')
            ids.add(req['fragmentId'])
        check(len(ids)==len(expected.get(key,[None])), key+' eligible count')
        for fid in ids:
            check(fid not in seen, 'duplicate fragment')
            seen[fid]=key
    projections = {k:[] for k in expected}
    remaining = set(seen)
    for path in root.rglob('*.l3-intent-production.json'):
        if path.relative_to(root).parts[0]=='configured':
            continue
        record = read(path)
        request = record.get('request') or {}
        candidates = request.get('candidates',[])
        if not any(x['finding']['fragment']['id'] in seen for x in candidates):
            continue
        response = produce(request)
        check(response==record['response'], str(path)+' discovery replay differs')
        for item, profile in zip(candidates,response['profiles']):
            f = item['finding']
            fid = f['fragment']['id']
            if fid not in seen:
                continue
            check(fid in remaining, 'duplicate transcript '+fid)
            remaining.remove(fid)
            ob = analyze(f,item['compilerFunctions'])
            key = seen[fid]
            check(profile['observationBoundary']['identity']==ob['obligationIdentity']
                  and profile['requiredProperties']==ob['requiredProperties'], key+' binding')
            p = ob['logicalProjection']
            print(key, fid, p or 'control only')
            if key in controls:
                check(p is None, key+' unexpected memory')
            else:
                projections[key].append((p['domain'],p['objectBytes'],tuple(
                    (x['kind'],x['offset'],x['widthBytes']) for x in p['accesses'])))
    check(not remaining, 'Missing transcripts '+str(sorted(remaining)))
    for k,v in expected.items():
        check(sorted(projections[k])==sorted(v), k+' geometry '+str(projections[k]))
    print('PASS static classification and coordinate replay only',batch['batchIdentity'])


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('pilot',type=Path)
    audit(parser.parse_args().pilot)
