"""Separate closed-world experiment on pinned inputs. No changes to discovery."""
import argparse
import json
from pathlib import Path
import re
import shutil

from phase467f4f_audit import corpus, require, save


def read(path):
    return json.loads(path.read_bytes())


def driver(probe, fn):
    """Only the pinned integer carrier shape; never guess other prototypes."""
    name = probe['function']
    types = fn['parameterTypes']
    scalar = fn['returnType']
    require(re.fullmatch(r'[A-Za-z_]\w*', name) and name == fn['name']
            and scalar in ('U', 'uint64_t', 'unsigned long', 'unsigned long long')
            and types == [scalar, scalar, scalar + ' *'], 'unreviewed stream signature')
    # A valid private object even for the unused pointer. Return a finite
    # observation of the call, without supplying a translation or proof.
    return ('int main(void){ ' + scalar + ' value = 0; return (int)('
            + name + '(0, 1, &value) & 255u); }\n')


def check_route(cmd, closed, stream):
    require(('--closed-program' in cmd) == closed, 'closed option mismatch')
    require(('--immutable-driver' in cmd) == (stream and closed), 'driver option mismatch')
    require('--instruction-stream-sync-registry' not in cmd, 'unexpected sync registry')


def summarize(item):
    return dict(status=item['status'], levels=item.get('programValidationLevels'),
                reasons=item.get('reasonCodes'), coverage=(item.get('l3Coverage') or {}).get('counts'),
                boundedFenceRecords=len(item.get('l3BoundedFenceResults') or []),
                boundedStreamRecords=len(item.get('l3ImmutableStreamResults') or []))


def run(out, paths, frontend, closed, harness, jobs, rows):
    from riscv2x86_py import automatic_batch_cli as auto
    from riscv2x86_py.batch_evaluation_cli import run_batch_evaluation
    inv = out/'inventory'
    out.mkdir()
    info = auto.prepare_automatic_inventory(next(iter(paths.values())).parent, inv,
        frontend=frontend, selected_sources=frozenset(paths.values()), timeout=600,
        closed_program=closed, harness_directory=harness)
    require({x['caseId'] for x in info['programs']} == set(paths)
            and len(info['programs']) == len(paths), 'inventory drift')
    for entry in info['programs']:
        key = entry['caseId']
        req = read(inv/'cases'/key/auto.BATCH_DESCRIPTOR_NAME)['request']
        cmd = req['translationCommand']
        row = rows[key] = dict(mode=entry['harnessMode'], inspection=entry['inspectionError'],
            flags=[v for v in cmd if v in ('--closed-program','--immutable-driver','--discover-l3')])
        require((Path(req['sourceRoot'])/req['sourceRelativePath']).resolve() == paths[key],
                'source mismatch')
        require(entry['hasMain'] == (harness is None), 'unexpected entry')
        if harness:
            require(entry['harnessMode'] == 'explicit-common-harness'
                    and Path(entry['explicitHarnessManifest']).resolve() ==
                    harness/(key+'.harness.json'), 'driver mismatch')
        check_route(cmd, closed, harness is not None)
    batch = run_batch_evaluation(inv/'cases', out/'batch', jobs=jobs)
    require(len(batch['cases']) == len(paths) and
            {x['caseId'] for x in batch['cases']} == set(paths), 'batch drift')
    for item in batch['cases']:
        rows[item['caseId']].update(summarize(item))
    return batch['batchIdentity']


def main():
    from riscv2x86_py import automatic_batch_cli as auto
    from riscv2x86_py.immutable_sync import DOMAIN
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--review', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--jobs', type=int, choices=(1,2), default=2)
    ap.add_argument('--declare-closed', action='store_true', required=True,
                    help='private ordinary memory, single thread, trusted libc, no async observers')
    ap.add_argument('--declare-immutable', action='store_true',
                    help='initially coherent fixed executable image, no external writers or executable aliases')
    args = ap.parse_args()
    prior = args.review.resolve(strict=True)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    review = read(prior/'review.json')
    batch = read(prior/'batch/batch-evaluation.json')
    require(batch['batchIdentity'] == review['newBatch'], 'reference mismatch')
    cases = corpus()
    selected = {k for k, (_, ps) in cases.items() if len(ps)==1 and
                next(iter(ps.values()))['ops'] in (['fence'], ['fence.i'])}
    require(selected == set(review['cases']) == {x['caseId'] for x in batch['cases']}
            and len(selected) == len(batch['cases']), 'reference membership')
    ordinary, streams, frontends = {}, {}, set()
    result = dict(reference=review['newBatch'], semanticApproval=False,
                  immutableDeclared=args.declare_immutable, closedDeclared=args.declare_closed,
                  baseline={}, experiments={}, errors={}, entryFacts={})
    for item in batch['cases']:
        key = item['caseId']
        req = read(prior/'batch/cases'/key/'evaluation-request.json')
        cmd = req['translationCommand']
        frontends.add(Path(cmd[cmd.index('--frontend')+1]).resolve(strict=True))
        path = (Path(req['sourceRoot'])/req['sourceRelativePath']).resolve(strict=True)
        content, probes = cases[key]
        require(path.name == key+'.c' and path.read_bytes() == content, 'source drift '+key)
        probe, = probes.values()
        (streams if probe['ops']==['fence.i'] else ordinary)[key] = path
        result['baseline'][key] = summarize(item)
    require(len(frontends)==1 and len(ordinary)>0 and len(streams)>0, 'selection mismatch')
    frontend, = frontends
    require(shutil.disk_usage(out).free > 6*1024**3, 'low disk space')

    def execute(label, paths, closed, harness=None):
        record = result['experiments'][label] = dict(cases={}, closed=closed)
        try:
            record['batch'] = run(out/label, paths, frontend, closed, harness,
                                  args.jobs, record['cases'])
        except Exception as exc:
            result['errors'][label] = repr(exc)
        save(out/'summary.json', result)

    execute('ordinary-closed', ordinary, True)
    for key, path in streams.items():
        try:
            main_present, funcs = auto.inspect_entry_points(path, translation_only=True)
            probe, = cases[key][1].values()
            fn, = [x for x in funcs if x['name']==probe['function']]
            result['entryFacts'][key] = {k:fn.get(k) for k in
                ('returnType','parameterTypes','pointerParameters','compilerHarnessSignatureSupported')}
            require(not main_present, 'main already present')
            if not args.declare_immutable:
                continue
            harness = out/(key+'-driver')
            harness.mkdir()
            (harness/'invoke.c').write_text(driver(probe, fn))
            save(harness/(key+'.harness.json'), dict(schemaVersion=auto.EXPLICIT_HARNESS_SCHEMA,
                 sourceRelativePath=path.name, harnessPath='invoke.c', inputDomainId=DOMAIN))
            execute(key+'-driver-only', {key:path}, False, harness)
            execute(key+'-immutable', {key:path}, True, harness)
        except Exception as exc:
            result['errors'][key] = repr(exc)
    save(out/'summary.json', result)
    print(json.dumps(result, indent=2))
    return 2 if result['errors'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
