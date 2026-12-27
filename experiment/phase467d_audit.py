"""Replay existing local discovery/configured pairs. No batch submission."""
import argparse
from collections import Counter
import json
from pathlib import Path

from phase454_l3 import check, read, rows
from riscv2x86_py.translation_validation import program_artifact_from_dict
from riscv2x86_py.l3_trace_support import digest
from riscv2x86_py.l3_mechanism_selection import local_policy, LOCAL


def profile(routes):
    kinds = set(routes)
    check(kinds and kinds <= LOCAL.keys() and local_policy(kinds), 'unknown local route')
    return 'projection' if 'projection' in kinds else 'rmw'


def inventory(source, reqs):
    members = {}
    prefix = str(source.resolve()) + ':'
    for r in reqs:
        fid = r['fragmentId']
        loc = fid.removeprefix(prefix)
        check(fid.startswith(prefix) and loc and loc not in members, 'foreign/duplicate location')
        props = sorted((p['propertyId'], p['dimension'], p['unit']) for p in r['requiredProperties'])
        status = r['eligibilityStatus']
        check(status in ('eligible', 'not_applicable') and bool(props) == (status == 'eligible')
              and len(props) == len(set(props)), 'invalid classification '+loc)
        members[loc] = (status, props)
    check(members, 'empty manifest')
    return members


def discovery_report(case, source, result):
    """Use the request to locate the output even for nested build directories."""
    from riscv2x86_py.evaluation import evaluation_request_from_dict
    raw = result.get('sourceProgramArtifact')
    check(isinstance(raw, dict), 'missing source program artifact')
    artifact = program_artifact_from_dict(raw)
    request = evaluation_request_from_dict(read(case/'evaluation-request.json'))
    work = (case/'work').resolve(strict=True)
    check((Path(request.source_root)/request.source_relative_path).resolve() == source.resolve(),
          'discovery source mismatch')
    output = (work/request.source_build.output_relative_path).resolve(strict=True)
    check(output.is_relative_to(work) and output == Path(artifact.artifact_path).resolve(strict=True),
          'source output mismatch')
    check(digest(output) == artifact.artifact_digest, 'source output digest mismatch')
    report = (work/request.translated_report).resolve(strict=True)
    check(report.is_relative_to(work), 'foreign discovery report')
    return report


def plan(source, result, reqs, report):
    from riscv2x86_py.mechanism_route_checks import compiler_bound_findings
    from riscv2x86_py.l3_discovery import analyze
    from riscv2x86_py.l3_atomic_spec import spec
    from riscv2x86_py.l3_intent_requirements import classify_l3_requirements
    check(classify_l3_requirements(read(report)).to_dict() ==
          result['translationEvaluationLink']['l3Requirements'], 'stale discovery manifest')
    findings, snapshot = compiler_bound_findings(source, report)
    by_id = {f['fragment']['id']: f for f in findings}
    check(set(by_id) == {r['fragmentId'] for r in reqs}, 'fragment coverage')
    routes = {}
    for r in reqs:
        fid = r['fragmentId']
        f = by_id[fid]
        if r['eligibilityStatus'] == 'not_applicable':
            continue
        ob = analyze(f, snapshot['functions'])
        check(ob['requiredProperties'] == r['requiredProperties'] and ob['fragmentId'] == fid,
              'obligation mismatch '+fid)
        if ob.get('logicalProjection') is not None:
            check([p['propertyId'] for p in r['requiredProperties']] == ['memory.fragment-access']
                  and not ob.get('synchronizationObligations'), 'compound projection')
            kind = 'projection'
        else:
            seq = bool(f['approvalArtifact'].get('l2LrscProofFacts'))
            probe = spec(f, snapshot['functions'], _sequence=seq, _local_probe=True)
            check('probeIdentity' in probe and bool(probe.get('sequence')) == seq, 'missing local proof')
            kind = 'local-lrsc' if seq else 'local-atomic'
        routes[fid[len(str(source.resolve()))+1:]] = kind
    return routes


def coverage(c, members, executed):
    props = Counter(p[0] for _, items in members for p in items)
    statuses = Counter(s for s, _ in members)
    n = statuses['eligible']
    done = n if executed else 0
    expected = dict(intentClassification=len(members), eligibility=n, attempted=done,
                    completeExecution=done, architecturalIntentVerified=done, notRun=n-done,
                    inconclusive=0)
    for k, v in expected.items():
        check(type(c['counts'][k]) is int and c['counts'][k] == v, 'coverage '+k)
    for k, v in dict(recognizedFragmentCount=len(members), eligibilityCounts=dict(statuses),
                     requiredPropertyCounts=dict(props), uninvokedPropertyCounts={} if executed else dict(props),
                     providerInvocationCounts={'explicit': done} if done else {}).items():
        check(c[k] == v, 'coverage '+k)
    check(not c.get('coverageErrorCases') and not c.get('unclassifiedWithoutRequirement'), 'coverage gaps')


def actual(source, result):
    from riscv2x86_py.l3_production_acceptance import audit_evaluation
    audit = audit_evaluation(result)
    routes = {}
    prefix = str(source.resolve())+':'
    for a in result['attempts']:
        for layer in a['validation']['layers']:
            if layer['level'] == 'L3':
                loc = a['fragmentId'].removeprefix(prefix)
                check(a['fragmentId'].startswith(prefix) and loc not in routes, 'duplicate/foreign execution')
                routes[loc] = json.loads(layer['detail'])['contract']['kind']
    check(audit['status']=='verified' and audit['programExecutionUnitCount']==len(routes), 'replay')
    return routes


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
