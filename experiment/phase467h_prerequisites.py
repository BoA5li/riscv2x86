"""Read-only triage of F4F discovery evidence. Never schedules or approves a case."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re

import phase467f4f_audit as prior
from phase467f4f_audit import require
from riscv2x86_py.translation_preflight import identity

REJECTED = 'evaluation.translation-preflight-rejected'
FRONTEND = 'evaluation.translation-frontend-failed'


def read(path):
    return json.loads(path.read_bytes())


def preflight(case, request, source, result, reasons):
    from riscv2x86_py.translation_preflight import read_preflight_failure
    work = (case/'work').resolve(strict=True)
    report = (work/request['translatedReport']).resolve()
    require(report.is_relative_to(work) and
            Path(str(report)+'.preflight.json').resolve().is_relative_to(work), 'foreign report')
    command, = [c for c in result['commands'] if c['phase'] == 'translation']
    failure = read_preflight_failure(report, source, command['command'], command['returnCode'])
    require(failure == result['translationEvaluationLink']['preflightFailure']
            and failure['reasonCode'] in reasons and not command['timedOut'], 'preflight drift')
    return failure


def signature(failure, source):
    # Diagnostic clustering only. Never infer an offending probe from co-occurrence.
    stderr = failure['diagnostics'].get('stderr') or ''
    lines = stderr.splitlines()
    line = next((x for x in lines if 'error:' in x.lower()), failure['detail'])
    line = line.replace(str(source), '<source>').replace(source.name, '<source>')
    line = re.sub(r'<source>:\d+(:\d+)?', '<source>', line)
    return ' | '.join((failure['failureStage'], failure['exceptionType'], line.strip()[:300]))


def audit(folder, discovery, corpus, parse):
    batch = discovery/'batch'
    data = read(batch/'batch-evaluation.json')
    require(identity({k:v for k,v in data.items() if k != 'batchIdentity'}) == data['batchIdentity'],
            'batch digest mismatch')
    records = read(folder/'cases.json')
    summary = read(folder/'summary.json')
    items = {r['caseId']: r for r in data['cases']}
    require(data['batchIdentity'] and data['batchIdentity'] == summary['batchIdentity']
            and summary['corpusSha256'] == prior.PIN, 'batch or corpus mismatch')
    require(len(items) == len(data['cases']) == data['caseCount'] == summary['programs']
            and items.keys() == records.keys() == corpus.keys(), 'case membership')
    details, first, stages, eligibility = {}, Counter(), Counter(), Counter()
    groups, diagnostics, missing = defaultdict(list), defaultdict(list), Counter()
    for key, (content, probes) in corpus.items():
        item, rec = items[key], records[key]
        case = batch/'cases'/key
        request = read(case/'evaluation-request.json')
        src = (Path(request['sourceRoot'])/request['sourceRelativePath']).resolve(strict=True)
        require(src == discovery.parent/'input'/(key+'.c') and src.read_bytes() == content
                and (batch/item['resultPath']).resolve(strict=True) == case/'evaluation-result.json',
                key+' source or result mismatch')
        result = read(case/'evaluation-result.json')
        payload = {k:v for k,v in result.items() if k not in ('evaluationIdentity','replayArtifact')}
        require(identity(payload) == result['evaluationIdentity'] == item['evaluationIdentity'],
                key+' evaluation digest mismatch')
        levels = item.get('programValidationLevels') or {}
        reasons = item.get('reasonCodes', [])
        require(item['status'] == rec['status'] == result['status'] and levels == rec['levels']
                and reasons == rec['reasons'] and set(reasons) == set(result['reasonCodes']),
                key+' evaluation mismatch')
        layer = next((k for k in ('L0','L1','L2') if levels.get(k) != 'verified'),
                     'program' if item['status'] != 'verified' else None)
        stage = rec['stage']
        require((stage == 'prerequisite') == bool(layer) and rec.get('firstUnverified') == layer
                and stage != 'audit_error', key+' stage mismatch')
        stages[stage] += 1
        manifest = (result.get('translationEvaluationLink') or {}).get('l3Requirements')
        rows = parse(manifest).requirements if manifest is not None else []
        extra = prior.reconcile(probes, rows, src)
        require(extra == rec['extraLocations'] and probes.keys() == rec['fragments'].keys(),
                key+' inventory mismatch')
        for loc, probe in probes.items():
            saved = rec['fragments'][loc]
            require(all(saved[k] == v for k,v in probe.items()), key+' probe mismatch')
            eligibility[probe['eligibility']] += 1
            if probe['eligibility'] == 'missing':
                missing[layer or stage] += 1
        if not layer:
            continue
        first[layer] += 1
        flags = sorted(set(reasons) & {REJECTED, FRONTEND,
            'evaluation.translation-outcome-unsupported','evaluation.translation-outcome-needs-route',
            'l2.interface.fence-artifact-authority'})
        groups[layer+' / '+(' + '.join(flags) or 'other')].append(key)
        row = details[key] = dict(firstUnverified=layer, reasons=reasons, levels=levels,
                                  probes=probes, resultPath=item['resultPath'])
        if REJECTED in reasons or FRONTEND in reasons:
            require(REJECTED in reasons, key+' unbound frontend failure')
            try:
                failure = preflight(case, request, src, result, reasons)
            except (OSError, KeyError, TypeError, ValueError) as exc:
                raise ValueError(key+' preflight: '+str(exc)) from exc
            row['preflight'] = failure
            diagnostics[signature(failure, src)].append(key)
    require(first == summary['firstUnverified'] and stages == summary['stages']
            and eligibility == summary['eligibility'] and sum(eligibility.values()) == summary['probes'],
            'audit totals differ')
    return dict(batchIdentity=data['batchIdentity'], programs=len(items), prerequisite=len(details),
                firstUnverified=first, eligibility=eligibility, missingProbesByFirstLayerOrStage=missing,
                programGroups=groups, preflightDiagnostics=diagnostics,
                semanticApproval=False, l3ExecutionRequested=False), details


def main():
    from riscv2x86_py.l3_intent_requirements import parse_l3_requirement_manifest
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('audit','discovery','output'):
        parser.add_argument('--'+name, required=True, type=Path)
    args = parser.parse_args()
    summary, details = audit(args.audit, args.discovery.resolve(strict=True), prior.corpus(),
                             parse_l3_requirement_manifest)
    args.output.mkdir(parents=True, exist_ok=False)
    prior.save(args.output/'details.json', details)
    prior.save(args.output/'summary.json', summary)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
