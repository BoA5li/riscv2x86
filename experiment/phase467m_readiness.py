"""Compare fresh public discovery with historical evidence. Never accepts L3 results."""
import argparse
from collections import Counter, defaultdict
import importlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import phase467l_evidence as inventory
from phase467l_evidence import check, read, corpus


def scope(rec):
    # Keep level and inventory drift visible even when routing stays unchanged.
    return dict(stage=rec['stage'], routes=rec.get('plan', {}).get('routes', {}),
                levels=rec.get('levels'), status=rec.get('status'), extra=rec.get('extraLocations'),
                inspection=rec.get('inspectionReasons'),
                first=rec.get('firstUnverified'), reasons=sorted(rec.get('reasons', [])),
                fragments={loc: [row['eligibility'], sorted(row['declared']), row.get('route')]
                           for loc, row in rec['fragments'].items()})


def compare(old, new, history, bounded, hits):
    check(old.keys() == new.keys(), 'membership drift')
    changes, queues = {}, defaultdict(list)
    for key in sorted(new):
        before, after = scope(old[key]), scope(new[key])
        if before != after:
            changes[key] = dict(before=before, after=after)
        if key in bounded:
            group = 'bounded_reference_only'
        elif key in changes:
            group = 'review_change'
        elif after['stage'] != 'route_candidate':
            group = after['stage']
        elif key in history:
            group = 'receipt_review'
        elif hits.get(key):
            group = 'batch_review'
        else:
            group = 'unmatched'
        queues[group].append(key)
    return changes, queues


def backend(name, path):
    if not path.is_file():
        return dict(status='missing_at_path', path=str(path))
    try:
        module = importlib.import_module('riscv2x86_py.l3_'+name+'_backend')
        module.validate(path)
        return dict(status='validated', path=str(path), identity=read(path)['backendIdentity'])
    except Exception as exc:
        return dict(status='validation_error', path=str(path), error=repr(exc)[:500])


def main():
    from phase467h_prerequisites import audit
    from riscv2x86_py.l3_intent_requirements import parse_l3_requirement_manifest as parse
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ('legacy', 'run', 'closed', 'replay', 'discovery', 'output'):
        ap.add_argument('--'+name, type=Path, required=True)
    ap.add_argument('--lrsc', type=Path)
    ap.add_argument('--jobs', type=int, default=2)
    a = ap.parse_args()
    run, out = a.run.resolve(), a.output.resolve()
    check(a.jobs > 0, 'jobs')
    out.mkdir(parents=True, exist_ok=False)
    fresh = out/'fresh'

    def revision():
        subprocess.run(['git','diff','--quiet','HEAD','--','pytools','experiment/*.py',
                        'runtime','catalog'],check=True)
        return subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()

    head = revision()
    programs = corpus.corpus()
    base, _ = audit(a.replay, a.discovery.resolve(), programs, parse)
    old = read(a.replay/'cases.json')
    history, warnings = inventory.receipts(run, programs, old)
    bounded = inventory.bounded(a.closed.resolve(), programs)
    legacy = read(a.legacy/'details.json')
    hits = legacy['hits']
    check(read(a.legacy/'summary.json')['discoveryBatch'] == base['batchIdentity']
          and legacy['groups'] == inventory.queue(old, history, bounded, hits), 'inventory drift')
    receipts = read(run/'groups'/inventory.G/'combined.json')['batches']
    front_path, digest = receipts[0]['pins'][1:3]
    front = Path(front_path)
    check(all(r['pins'][1:3] == [front_path,digest] for r in receipts)
          and os.access(front, os.X_OK) and inventory.runner.sha(front) == digest,
          'frontend changed or unavailable')
    checks = {n:backend(n, a.lrsc.resolve() if n == 'lrsc' and a.lrsc else
                        run/'backends'/n/'backend.json') for n in ('control','atomic','lrsc')}
    pre = dict(commit=head, frontend=str(front), frontendDigest=digest,
               backends=checks, dependencyWarnings=warnings)
    corpus.save(out/'preflight.json', pre)
    print(json.dumps(pre), flush=True)
    check(shutil.disk_usage(out).free > 6*2**30, 'low initial free space')
    print('Starting public discovery', flush=True)
    with (out/'discovery.log').open('w') as log:
        subprocess.run([sys.executable, '-u', corpus.__file__, '--discover', '--frontend',
                        str(front), '--output', str(fresh), '--jobs', str(a.jobs)],
                       stdout=log, stderr=subprocess.STDOUT, check=True)
    check(head == revision() and inventory.runner.sha(front) == digest, 'execution drift')
    current, details = audit(fresh, fresh/'discovery', programs, parse)
    corpus.save(out/'prerequisites.json', dict(summary=current, details=details))
    new = read(fresh/'cases.json')
    changes, queues = compare(old, new, history, bounded, hits)
    entries = inventory.entries(fresh/'discovery', programs)
    suspects = set(entries['pointerSpellingReview'])
    overlap = sorted(suspects.intersection(entries['inspectionErrors']))
    corpus.save(out/'details.json', dict(changes=changes, queues=queues, entries=entries))
    summary = read(fresh/'summary.json')
    report = dict(**pre, historicalBatch=base['batchIdentity'], evidenceReaccepted=False,
                  **{k:summary[k] for k in ('batchIdentity','programs','probes','stages',
                     'routes','eligibility','firstUnverified','missingHints','opcodeDifferences',
                     'semanticApproval','l3ExecutionRequested')},
                  changed=len(changes), sampleChanges=list(changes)[:15],
                  queues={g:len(v) for g,v in queues.items()},
                  candidateRouteOccurrences={g:Counter(r for k in keys
                      if new[k]['stage']=='route_candidate'
                      for r in new[k]['plan']['routes'].values()) for g,keys in queues.items()},
                  pointerReview=len(suspects), missingSnapshots=len(entries['missingSnapshots']),
                  inspectionErrors=len(entries['inspectionErrors']),
                  pointerAndInspectionErrors=overlap)
    corpus.save(out/'summary.json', report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
