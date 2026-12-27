"""Replay existing local discovery/configured pairs. No batch submission."""
import argparse
from collections import Counter
import json
from pathlib import Path

from phase454_l3 import check, read, rows
from riscv2x86_py.l3_trace_support import digest
from riscv2x86_py.l3_local_dispatch import (
    profile, inventory, discovery_report, plan, coverage, actual,
)


def run(group, root, seen):
    dirs = [root/(group+'-discovery'), root/group]
    batches = [read(d/'batch/batch-evaluation.json') for d in dirs]
    left, right = map(rows, batches)
    from phase465_validate import GROUPS
    # Fixed pilot membership is an acceptance oracle only, never a routing input.
    oracle = {'case_%03d'%i:n for i,n in GROUPS[group][1].items()}
    from riscv2x86_py.l3_intent_requirements import parse_l3_requirement_manifest
    check(not seen.intersection(oracle), 'duplicate pilot membership')
    seen.update(oracle)
    total, kinds, errors, passed = [], Counter(), {}, []
    for key in sorted((left.keys() | right.keys()) - oracle.keys()):
        errors[key] = dict(stage='membership', message='unexpected case')
    for key in sorted(oracle):
        stage = 'membership'
        try:
            check(key in left and key in right, 'missing discovery or configured result')
            stage = 'source'
            paths = [d/'input'/(key+'.c') for d in dirs]
            check(paths[0].read_bytes()==paths[1].read_bytes(), 'source changed')
            for i, (d, row) in enumerate(zip(dirs, (left[key],right[key]))):
                side = 'configured' if i else 'discovery'
                stage = side+'.result'
                path = d/'batch'/row['resultPath']
                check(path.resolve() == (d/'batch/cases'/key/'evaluation-result.json').resolve(),
                      'foreign result')
                result = read(path)
                stage = side+'.manifest'
                manifest = result['translationEvaluationLink']['l3Requirements']
                reqs = list(parse_l3_requirement_manifest(manifest).requirements)
                current = inventory(paths[i],reqs)
                stage = side+'.coverage'
                coverage(row['l3Coverage'], list(current.values()), bool(i))
                if not i:
                    members = current
                    stage = 'discovery.artifact'
                    report = discovery_report(path.parent,paths[i],result)
                    stage = 'discovery.route'
                    routes = plan(paths[i],result,reqs,report)
                    print(key, 'derived', routes, flush=True)
                    check(profile(routes.values())==group and len(routes)==oracle[key], 'profile/size mismatch')
                else:
                    stage = 'configured.obligations'
                    check(members==current, 'classification or property drift')
                    check(row['status']=='verified' and all(row['programValidationLevels'][k]=='verified'
                          for k in ('L0','L1','L2','L3')), 'incomplete layers')
                    stage = 'configured.replay'
                    observed = actual(paths[i],result)
                    stage = 'configured.route'
                    check(observed==routes, f'execution route mismatch: {observed} vs {routes}')
            total.extend(members.values())
            kinds.update(routes.values())
            passed.append(key)
            print(key, 'replay PASS', flush=True)
        except Exception as exc:
            errors[key] = dict(stage=stage, message=repr(exc))
            print(key, stage, repr(exc), flush=True)
    aggregate = 'not_checked'
    if not errors:
        aggregate = 'verified'
        for i,b in enumerate(batches):
            try:
                coverage(b['l3Coverage'],total,bool(i))
            except Exception as exc:
                aggregate = 'failed'
                errors[dirs[i].name] = dict(stage='batch.coverage',message=repr(exc))
    props = Counter(p[0] for _, items in total for p in items)
    return dict(expectedCases=len(oracle), cases=len(passed), replayedCases=passed,
                classified=len(total), routes=dict(kinds), properties=dict(props),
                aggregateCoverage=aggregate, errors=errors)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('projection','rmw'):
        parser.add_argument('--'+name, type=Path, required=True)
    seen, summaries, errors = set(), {}, {}
    for name, path in vars(parser.parse_args(argv)).items():
        try:
            summaries[name] = run(name,path.resolve(),seen)
            if summaries[name]["errors"]:
                errors[name] = summaries[name]["errors"]
        except Exception as exc:
            import traceback
            traceback.print_exc()
            errors[name] = repr(exc)
    print(json.dumps(dict(groups=summaries, errors=errors, replayPassed=not errors,
                          automaticExecutionTested=False, fullCorpusValidated=False), indent=2))
    return 3 if errors else 0


if __name__ == '__main__':
    raise SystemExit(main())
