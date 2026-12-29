"""Read-only historical inventory. Does not execute providers or renew acceptance."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path

import phase467f4f_audit as corpus
import phase467_step7 as runner

G = 'e17ff77b2f8ba2054abf7ed561e8363d98717c78'
K = 'a1029ac281179d25dd62d4239dc914679ac10e42'
ERRORS = (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError)


def check(ok, message):
    if not ok:
        raise ValueError(str(message))


def read(path):
    return json.loads(path.read_bytes())


def identity(obj):
    data = json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def batch(path):
    doc = read(path)
    check(identity({k:v for k,v in doc.items() if k != 'batchIdentity'}) == doc['batchIdentity'],
          'batch digest: '+str(path))
    items = {x['caseId']:x for x in doc['cases']}
    check(len(items) == doc['caseCount'] == len(doc['cases']), 'batch membership')
    return doc['batchIdentity'], items


def result(root, item, content):
    key = item['caseId']
    case = root/'cases'/key
    path = (root/item['resultPath']).resolve(strict=True)
    check(path == case/'evaluation-result.json', 'foreign result')
    request = read(case/'evaluation-request.json')
    src = (Path(request['sourceRoot'])/request['sourceRelativePath']).resolve(strict=True)
    check(src.read_bytes() == content, 'different input')
    raw = read(path)
    payload = {k:v for k,v in raw.items() if k not in ('evaluationIdentity','replayArtifact')}
    check(identity(payload) == raw['evaluationIdentity'] == item['evaluationIdentity']
          and raw['status'] == item['status'], 'evaluation drift')
    return raw, request, src


def receipts(run, programs, records):
    manifest = run.parent/'03-target-manifest.json'
    entries = read(manifest)['cases']
    root = run/'groups'/G
    combined = read(root/'combined.json')
    seen, verified, warnings = set(), [], set()
    for route, number, keys in runner.grouped(entries):
        group = root/f'{route}-{number:02d}'
        receipt = read(group/'accepted.json')
        attempt = (group/receipt['attempt']).resolve(strict=True)
        pins = receipt['pins']
        check(attempt.parent == group and attempt.name.startswith('attempt-'), 'attempt drift')
        check(receipt['keys'] == keys and not seen.intersection(keys)
              and pins[0] == G and pins[3] == runner.sha(manifest), 'receipt drift')
        invocation = read(attempt/'invocation.json')
        check(invocation['pins'] == pins and invocation['keys'] == keys, 'invocation drift')
        check(len(pins) == (7 if route == 'control' else 10), 'dependency fields')
        for n in [1, *range(4,len(pins),3)]:
            p = Path(pins[n])
            if not p.is_file() or runner.sha(p) != pins[n+(1 if n==1 else 2)]:
                warnings.add(str(p))
        summary = attempt/'result/summary.json'
        check(runner.sha(summary) == receipt['summary'], 'receipt digest')
        runner.audit(read(summary), keys, entries, attempt/'input')
        for key in keys:
            check(programs[key][0] == (attempt/'input'/(key+'.c')).read_bytes()
                  and records[key]['stage'] == 'route_candidate'
                  and list(records[key]['plan']['routes'].values()) == [route], key+' route drift')
        seen.update(keys)
        verified.append(receipt)
    check(combined == dict(batches=verified, verified=len(seen)), 'combined drift')
    return seen, sorted(warnings)


def levels_ok(item):
    return item['status']=='verified' and all(
        item['programValidationLevels'].get(k)=='verified' for k in ('L0','L1','L2','L3'))


def bounded(root, programs):
    doc = read(root/'summary.json')
    check(not doc['errors'] and doc['closedDeclared'] is True
          and doc['immutableDeclared'] is True, 'incomplete closed run')
    expected = {k:next(iter(p.values()))['ops'][0] for k,(_,p) in programs.items()
                if len(p)==1 and next(iter(p.values()))['ops'] in (['fence'],['fence.i'])}
    # Historical batch provenance only. These pins never select translation routes.
    expected_batches = {
        'sha256:417fe14a32850dab824458bd038fd9cd4747028fd1725cd74ce85e749cdd515a',
        'sha256:9435c79107f42d5824881b2a5cea64823c24bb416b634f88328ec133e83b0d11',
        'sha256:ac1f7e6db6ef79cc267c6d57b61b861992430159147079b95c2e9b2b086508ae'}
    check({exp['batch'] for exp in doc['experiments'].values()} == expected_batches,
          'unexpected Phase467K reference batches')
    seen, negative = {}, set()
    for label, exp in doc['experiments'].items():
        check(Path(label).name == label and label not in ('.','..'), 'experiment path')
        folder = root/label/'batch'
        bid, items = batch(folder/'batch-evaluation.json')
        check(bid==exp['batch'] and items.keys()==exp['cases'].keys(), 'closed batch drift')
        for key, item in items.items():
            stream = expected[key]=='fence.i'
            _, req, _ = result(folder,item,programs[key][0])
            cmd = req['translationCommand']
            if not exp['closed']:
                check(stream and key not in negative and item['status']=='needs_route'
                      and 'ISS_RUNTIME_CONTRACT_MISSING' in item['reasonCodes']
                      and '--closed-program' not in cmd and '--immutable-driver' not in cmd
                      and item['programValidationLevels']['L3']=='not_run', 'driver control')
                negative.add(key)
                continue
            counts = item['l3Coverage']['counts']
            check(key not in seen and levels_ok(item) and '--closed-program' in cmd
                  and ('--immutable-driver' in cmd)==stream, key+' closed scope')
            for name, value in dict(eligibility=1,attempted=1,completeExecution=1,notRun=0,
                    inconclusive=0,architecturalIntentVerified=0,
                    boundedFenceIntentVerified=int(not stream),
                    boundedImmutableStreamVerified=int(stream)).items():
                check(type(counts[name]) is int and counts[name]==value, key+' '+name)
            check(len(item['l3ImmutableStreamResults'])==int(stream)
                  and len(item['l3BoundedFenceResults'])==int(not stream), key+' evidence')
            seen[key] = dict(kind=expected[key],batch=bid)
    check(seen.keys()==expected.keys() and negative=={k for k,v in expected.items() if v=='fence.i'},
          'bounded membership')
    return seen


def compatible(raw, src, probes):
    """Compare eligible locations and declared properties, never just case totals."""
    wanted = {loc:sorted(p['declared']) for loc,p in probes.items() if p['eligibility']=='eligible'}
    found = {}
    for row in raw['translationEvaluationLink']['l3Requirements']['requirements']:
        if row['eligibilityStatus']!='eligible':
            continue
        prefix = str(src)+':'
        fid = row['fragmentId']
        check(fid.startswith(prefix) and fid[len(prefix):] not in found, 'fragment binding')
        found[fid[len(prefix):]] = sorted(p['propertyId'] for p in row['requiredProperties'])
    return bool(wanted) and wanted==found


def scan(roots, targets, programs, records):
    hits, issues, visited = defaultdict(list), [], set()
    def problem(exc):
        issues.append(str(exc))
    for root in roots:
        for folder, dirs, files in os.walk(root, onerror=problem):
            if 'batch-evaluation.json' not in files:
                continue
            folder = Path(folder).resolve()
            if folder in visited:
                continue
            visited.add(folder)
            try:
                bid, items = batch(folder/'batch-evaluation.json')
            except ERRORS as exc:
                issues.append(f'{folder}: {exc}')
                continue
            for key in sorted(targets.intersection(items)):
                try:
                    item = items[key]
                    if not levels_ok(item):
                        continue
                    raw, _, src = result(folder,item,programs[key][0])
                    counts = item['l3Coverage']['counts']
                    required = sum(p['eligibility']=='eligible' for p in records[key]['fragments'].values())
                    if (required and all(type(counts.get(k)) is int and counts[k]==required for k in
                            ('eligibility','attempted','completeExecution','architecturalIntentVerified'))
                            and compatible(raw,src,records[key]['fragments'])):
                        hits[key].append(dict(batch=bid,path=str(folder),evaluation=item['evaluationIdentity']))
                    else:
                        issues.append(f'{folder}/{key}: scope or coverage differs')
                except ERRORS as exc:
                    issues.append(f'{folder}/{key}: {exc}')
    return hits, issues, len(visited)


def queue(records, history, scoped, hits):
    groups = defaultdict(list)
    for key, r in sorted(records.items()):
        if key in scoped:
            group = 'bounded_only'
        elif key in history:
            group = 'historical_receipt_review'
        elif r['stage']=='route_candidate':
            group = 'matched_batch_review' if hits.get(key) else 'no_matching_batch_found'
        else:
            group = r['stage']
        groups[group].append(key)
    return groups


def entries(discovery, programs):
    inventory = discovery/'inventory/automatic-inventory.json'
    docs = {e['caseId']:e for e in read(inventory)['programs']} if inventory.is_file() else {}
    suspect, missing, errors = {}, [], {}
    for key,(data,_) in programs.items():
        entry = docs.get(key,{})
        if entry.get('inspectionError'):
            errors[key] = entry['inspectionError']
        case = discovery/'batch/cases'/key
        req = read(case/'evaluation-request.json')
        snapshot = (case/'work'/req['translatedReport']).with_name('compiler-candidates.json')
        if not snapshot.is_file():
            missing.append(key)
            continue
        doc = read(snapshot)
        if doc.get('sourceDigest') != 'sha256:'+hashlib.sha256(data).hexdigest():
            missing.append(key)
            continue
        for fn in doc['functions']:
            types = fn.get('parameterTypes') or []
            pointers = set(fn.get('pointerParameters') or [])
            if any('*' in name and i not in pointers for i,name in enumerate(types)):
                suspect.setdefault(key,[]).append(dict(name=fn['name'],types=types,
                    supported=fn.get('compilerHarnessSignatureSupported'),
                    hasMain=entry.get('hasMain'),mode=entry.get('harnessMode')))
    return dict(pointerSpellingReview=suspect,missingSnapshots=missing,
                inspectionErrors=errors,inventoryEntries=len(docs))


def main():
    from phase467h_prerequisites import audit
    from riscv2x86_py.l3_intent_requirements import parse_l3_requirement_manifest
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('discovery','replay','run','closed','output'):
        ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--search',type=Path,action='append',required=True)
    a = ap.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    roots = [p.resolve(strict=True) for p in a.search]
    check(all(p.is_dir() for p in roots),'search directories')
    discovery = a.discovery.resolve(strict=True)
    print('Verifying historical corpus and discovery',flush=True)
    programs = corpus.corpus()
    base, _ = audit(a.replay,discovery,programs,parse_l3_requirement_manifest)
    records = read(a.replay/'cases.json')
    entries_report = entries(discovery, programs)
    print('Checking historical receipts and bounded configuration',flush=True)
    history,warnings = receipts(a.run.resolve(strict=True),programs,records)
    scoped = bounded(a.closed.resolve(strict=True),programs)
    check(not history.intersection(scoped),'scope overlap')
    candidates = {k for k,v in records.items() if v['stage']=='route_candidate'}
    targets = candidates-history-scoped.keys()
    print('Searching historical batches for',len(targets),'other candidates',flush=True)
    hits, issues, count = scan(roots,targets,programs,records)
    groups = queue(records,history,scoped,hits)
    probes = [p for r in records.values() for p in r['fragments'].values()]
    report = dict(mode='historical inventory only',semanticApproval=False,
        latestDiscoveryExecuted=False, evidenceReaccepted=False,
        discoveryBatch=base['batchIdentity'], programs=len(records),probes=len(probes),
        stages=Counter(r['stage'] for r in records.values()),eligibility=base['eligibility'],
        eligibleProperties=Counter(x for p in probes if p['eligibility']=='eligible' for x in p['declared']),
        historicalCommit=G,historicalReceipts=len(history),dependencyWarnings=warnings,
        boundedReferenceCommit=K,boundedCases=scoped,
        groups={k:len(v) for k,v in groups.items()},batchesScanned=count,
        scanNotes=len(issues),sampleNotes=issues[:4], uniqueMatchedPrograms=len(hits),
        queueKeys={k:v for k,v in groups.items() if k in ('no_matching_batch_found','matched_batch_review')},
        routeWork={label:Counter('+'.join(sorted(set(records[k]['plan']['routes'].values())))
                        for k in keys) for label,keys in groups.items()
                   if label in ('matched_batch_review','no_matching_batch_found','historical_receipt_review')},
        inventoryEntries=entries_report['inventoryEntries'],missingSnapshots=len(entries_report['missingSnapshots']),
        pointerReviewCases=sorted(entries_report['pointerSpellingReview']),
        inspectionErrorCount=len(entries_report['inspectionErrors']),
        pointerAndInspectionError=sorted(set(entries_report['inspectionErrors']) &
                                         set(entries_report['pointerSpellingReview'])))
    corpus.save(a.output/'details.json',dict(groups=groups,hits=hits,notes=issues,entryReview=entries_report))
    corpus.save(a.output/'summary.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    main()
