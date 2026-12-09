#!/usr/bin/env python3
"""Freeze GMP admission by occurrence and context and batch the original translator."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
from tempfile import mkdtemp

from qualify_gmp_campaign import EVIDENCE_ERRORS, SCHEMA as CAMPAIGN, deployment as d
from qualify_gmp_instances import checked_receipt
from qualify_gmp_static import BATCH, SCHEMA as STATIC, VERIFIED
from reconcile_gmp_archive_members import SCHEMA as ORIGINS

from riscv2x86_py import native_original_pipeline as original
from riscv2x86_py.ghidra_configuration import resolve_install_dir
from riscv2x86_py.project_acquisition import StageFailure, publish_checked
from riscv2x86_py.verification_session import session

PLAN = 'riscv2x86.gmp-evaluation-roster.v1'
RUN = 'riscv2x86.gmp-translation-batch.v1'
ROW = 'riscv2x86.gmp-context-translation.v1'
READY = 'ready_for_original_translation_trial'


def index(rows, key):
    indexed = {key(row): row for row in rows}
    if len(indexed) != len(rows):
        raise ValueError('GMP_EVALUATION_DUPLICATE_IDENTITY')
    return indexed


def occurrence_key(row):
    return row['occurrenceIdentity'], row['contextIdentity']


def frozen_input(path, schema, identity):
    ref = d.snapshot(path)
    value = checked_receipt(ref['path'], schema=schema, identity_key=identity)
    d.verify_snapshot(ref)
    return ref, value


def static_qualifications(rows, origins, coverage, occurrences):
    original_rows = index(origins['contexts'], lambda row: row['contextIdentity'])
    if rows.keys() != original_rows.keys():
        raise ValueError('GMP_EVALUATION_STATIC_ROSTER_MISMATCH')
    keys, qualified, reports = set(), {}, {}
    for cid, row in rows.items():
        ids = row['occurrenceIdentities']
        if ids != original_rows[cid]['occurrenceIdentities'] or len(ids) != len(set(ids)):
            raise ValueError('GMP_EVALUATION_STATIC_OCCURRENCES_MISMATCH')
        keys.update((oid, cid) for oid in ids)
        refs = row['verifiedQualifications']
        for ref in refs:
            path = ref['path']
            if path not in reports:
                pinned, report = frozen_input(path, STATIC, 'qualificationIdentity')
                if (report['archiveOriginIdentity'] != origins['reconciliationIdentity']
                        or report['source']['archiveInventoryIdentity'] != origins['archiveInventoryIdentity']):
                    raise ValueError('GMP_EVALUATION_STATIC_QUALIFICATION_MISMATCH')
                reports[path] = (pinned, index(report['contexts'], lambda item: item['contextIdentity']))
            pinned, evidence = reports[path]
            result = evidence.get(cid, {})
            if (pinned != ref or result.get('status') != VERIFIED
                    or result.get('occurrenceIdentities') != ids):
                raise ValueError('GMP_EVALUATION_STATIC_QUALIFICATION_MISMATCH')
        if refs:
            qualified.update({(oid, cid): refs for oid in ids})
    if (not keys <= occurrences.keys() or len(keys) != coverage['occurrenceCount']
            or len(qualified) != coverage['verifiedOccurrenceCount']):
        raise ValueError('GMP_EVALUATION_STATIC_COUNT_MISMATCH')
    return keys, qualified


def freeze(campaign_path, origins_path, coverage_path, excluded_contexts=()):
    campaign_ref, campaign = frozen_input(campaign_path, CAMPAIGN, 'qualificationIdentity')
    origins_ref, origins = frozen_input(origins_path, ORIGINS, 'reconciliationIdentity')
    coverage_ref, coverage = frozen_input(coverage_path, BATCH, 'coverageIdentity')
    if (origins['qualificationIdentity'] != campaign['qualificationIdentity']
            or coverage['archiveOriginIdentity'] != origins['reconciliationIdentity']
            or coverage['testsFailed']):
        raise ValueError('GMP_EVALUATION_ADMISSION_REPORTS_MISMATCH')
    occurrences = index(campaign['occurrences'], occurrence_key)
    contexts = index(campaign['contexts'], lambda row: row['contextIdentity'])
    if (len(occurrences) != campaign['occurrenceCount'] or len(contexts) != campaign['contextCount']
            or any(cid not in contexts for _, cid in occurrences)
            or set(excluded_contexts) - contexts.keys()):
        raise ValueError('GMP_EVALUATION_ADMISSION_ROSTER_MISMATCH')
    static_rows = index(coverage['contexts'], lambda row: row['contextIdentity'])
    static_keys, qualified = static_qualifications(static_rows, origins, coverage, occurrences)

    grouped, excluded = defaultdict(list), []
    for key, row in sorted(occurrences.items()):
        oid, cid = key
        item = {'occurrenceIdentity': oid, 'contextIdentity': cid}
        if cid in excluded_contexts:
            if row['status'] == READY or key in qualified:
                raise ValueError('GMP_EVALUATION_EXCLUSION_IS_ALREADY_ADMITTED')
            item['reason'] = 'excluded_by_experiment_scope'
        elif row['status'] == READY:
            if key in static_keys or not contexts[cid]['pairedRouteCandidates']:
                raise ValueError('GMP_EVALUATION_SHARED_ROUTE_MISMATCH')
            item.update(route='shared', qualification=campaign_ref)
        elif key in qualified:
            item.update(route='static', qualifications=qualified[key])
        else:
            item['reason'] = 'static_qualification_missing' if key in static_keys else row['status']
        if 'reason' in item:
            excluded.append(item)
            continue
        statement = row.get('checkedDerivedStatement') or {}
        if not statement.get('bindingIdentity'):
            raise ValueError(f'GMP_EVALUATION_CANDIDATE_BINDING_REQUIRED:{oid}:{cid}')
        item['instanceBindingIdentity'] = statement['bindingIdentity']
        item['typedOperandContractsComplete'] = statement.get('typedOperandContractsComplete') is True
        grouped[cid].append(item)

    tasks = []
    for cid, items in sorted(grouped.items()):
        context = contexts[cid]
        bundle = context['bindingBundle']
        d.verify_snapshot(bundle)
        tasks.append({'contextIdentity': cid, 'bindingBundle': bundle, 'instances': items,
                      'pairedSharedRoutes': context.get('pairedRouteCandidates', [])})
    counts = Counter(row['route'] for task in tasks for row in task['instances'])
    if counts['shared'] != campaign['readyForOriginalTranslationTrialCount']:
        raise ValueError('GMP_EVALUATION_SHARED_COUNT_MISMATCH')
    d.verify_snapshots([campaign_ref, origins_ref, coverage_ref])
    return d.seal({
        'schemaVersion': PLAN, 'campaign': campaign_ref, 'archiveOrigins': origins_ref,
        'staticCoverage': coverage_ref, 'candidateCount': len(occurrences), 'contexts': tasks,
        'readyCounts': dict(counts), 'excluded': excluded, 'formalEvaluationPerformed': False,
    }, 'rosterIdentity')


def instance_outcomes(task, report):
    by_binding = index([row for row in report['findings'] if row.get('physicalEditBinding')],
                       lambda row: row['physicalEditBinding']['instanceBindingIdentity'])
    rows = []
    for instance in task['instances']:
        finding = by_binding.get(instance['instanceBindingIdentity'], {})
        rows.append({**instance, 'fragmentId': (finding.get('fragment') or {}).get('id'),
                     'translationOutcome': finding.get('translationOutcome') or 'not_observed'})
    return rows


def translate_context(task, output, install, timeout):
    work = Path(mkdtemp(prefix='attempt-', dir=output)) / 'original'
    bundle = task['bindingBundle']
    d.verify_snapshot(bundle)
    failure = None
    report = None
    with session():
        try:
            original.run(bundle['path'], work, ghidra_install_dir=install, timeout=timeout)
        except EVIDENCE_ERRORS + (StageFailure,) as exc:
            failure = {'type': type(exc).__name__, 'detail': str(exc)}
        translated = work / 'translation/result.json'
        if translated.is_file():
            checked = original.check_translation(translated)
            prepared = original.check_input(checked['input']['path'])
            if prepared['bundle'] != bundle:
                raise ValueError('GMP_EVALUATION_TRANSLATED_BUNDLE_MISMATCH')
            report = checked['report']
    return context_result(task, report, d.snapshot(work / 'result.json') if failure is None else None, failure)


def context_result(task, report, run, failure):
    if report:
        d.verify_snapshot(report)
        findings = d.read(report['path'])
        d.verify_snapshot(report)
    else:
        findings = {'findings': []}
    if run:
        d.verify_snapshot(run)
    return d.seal({'schemaVersion': ROW, 'task': task, 'failure': failure,
                   'originalRun': run, 'translatedReport': report, 'instances': instance_outcomes(task, findings)},
                  'contextResultIdentity')


def check_context(path, task):
    row = checked_receipt(path, schema=ROW, identity_key='contextResultIdentity')
    if row != context_result(task, row['translatedReport'], row['originalRun'], row['failure']):
        raise ValueError('GMP_EVALUATION_RESUME_CONTEXT_CHANGED')
    return row


def translate(roster, output, *, install, timeout, max_contexts, resume, route=None, contexts=()):
    ref, plan = frozen_input(roster, PLAN, 'rosterIdentity')
    d.verify_snapshots([plan['campaign'], plan['archiveOrigins'], plan['staticCoverage']])
    selected = set(contexts)
    tasks = [
        (number, task) for number, task in enumerate(plan['contexts'], 1)
        if (not selected or task['contextIdentity'] in selected)
        and (route is None or any(row['route'] == route for row in task['instances']))
    ]
    if selected - {task['contextIdentity'] for _, task in tasks}:
        raise ValueError('GMP_EVALUATION_CONTEXT_NOT_ON_SELECTED_ROUTE')
    install = resolve_install_dir(install)
    launcher = d.snapshot(install / 'support/pythonRun')
    config = {'roster': ref, 'launcher': launcher, 'tool': d.snapshot(__file__), 'timeoutSeconds': timeout}
    if route:
        config['selectedRoute'] = route
    if selected:
        config['selectedContexts'] = sorted(selected)
    output.mkdir(exist_ok=resume)
    settings = output / 'settings.json'
    if resume:
        if d.read(settings) != config:
            raise ValueError('GMP_EVALUATION_RESUME_SETTINGS_CHANGED')
    else:
        with settings.open('x') as stream:
            json.dump(config, stream)
    records = []
    started = 0
    for number, task in tasks:
        folder = output / f'context-{number:04}'
        result = folder / 'result.json'
        if result.is_file():
            row = check_context(result, task)
        elif max_contexts is None or started < max_contexts:
            started += 1
            folder.mkdir(exist_ok=True)
            row = translate_context(task, folder, str(install), timeout)
            publish_checked(result, row, lambda path: check_context(path, task))
        else:
            continue
        records.append(row)
    d.verify_snapshots([ref, launcher])
    observed = [item for row in records for item in row['instances']]
    expected = sum(plan['readyCounts'].values())
    counts = Counter(item['translationOutcome'] for item in observed)
    counts['not_scheduled'] = expected - len(observed)
    by_route = defaultdict(Counter)
    for item in observed:
        by_route[item['route']][item['translationOutcome']] += 1
    for name, total in plan['readyCounts'].items():
        by_route[name]['not_scheduled'] = total - sum(by_route[name].values())

    body = d.seal({'schemaVersion': RUN, **config, 'readyCandidateCount': expected,
                   'recordedContextCount': len(records), 'plannedContextCount': len(plan['contexts']),
                   'selectedContextCount': len(tasks),
                   'translationOutcomeCounts': dict(counts),
                   'translationOutcomeCountsByRoute': {name: dict(c) for name, c in by_route.items()},
                   'failedContextCount': sum(row['failure'] is not None for row in records),
                   'formalLayerStatusCounts': {level: {'not_run': expected} for level in ('L0', 'L1', 'L2', 'L3')},
                   'contexts': records, 'formalEvaluationPerformed': False}, 'translationBatchIdentity')
    # Publish each summary once so previously reported paths remain reproducible.
    path = Path(mkdtemp(prefix='summary-', dir=output)) / 'progress.json'
    publish_checked(path, body, lambda p: checked_receipt(p, schema=RUN, identity_key='translationBatchIdentity'))
    return path, body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    plan = sub.add_parser('freeze')
    for name in ('campaign', 'archive-origins', 'static-coverage', 'output'):
        plan.add_argument('--' + name, required=True, type=Path)
    plan.add_argument('--expect-ready', type=int)
    plan.add_argument('--exclude-context', action='append', default=[])
    batch = sub.add_parser('translate')
    batch.add_argument('--roster', required=True, type=Path)
    batch.add_argument('--output', required=True, type=Path)
    batch.add_argument('--ghidra-install-dir')
    batch.add_argument('--timeout-seconds', type=int, default=600)
    batch.add_argument('--max-contexts', type=int)
    batch.add_argument('--route', choices=('shared', 'static'))
    batch.add_argument('--context', action='append', default=[], help='Context identity to schedule (repeatable)')
    batch.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    try:
        if args.command == 'freeze':
            result = freeze(args.campaign, args.archive_origins, args.static_coverage, args.exclude_context)
            if args.expect_ready is not None and sum(result['readyCounts'].values()) != args.expect_ready:
                raise ValueError('GMP_EVALUATION_UNEXPECTED_READY_COUNT')
            path = args.output
            publish_checked(path, result, lambda p: checked_receipt(p, schema=PLAN, identity_key='rosterIdentity'))
            print(json.dumps({'readyCounts': result['readyCounts'], 'contextCount': len(result['contexts']),
                              'excludedCounts': dict(Counter(item['reason'] for item in result['excluded']))}))
        else:
            if not 1 <= args.timeout_seconds <= 86400 or (args.max_contexts is not None and args.max_contexts < 1):
                parser.error('invalid timeout or context limit')
            path, result = translate(args.roster, args.output, install=args.ghidra_install_dir,
                                     timeout=args.timeout_seconds, max_contexts=args.max_contexts,
                                     resume=args.resume, route=args.route, contexts=args.context)
            print(json.dumps({key: val for key, val in result.items()
                              if key.endswith(('Count', 'Counts', 'CountsByRoute'))}))
        print(path)
        return 0
    except EVIDENCE_ERRORS + (StageFailure,) as exc:
        print(f'GMP evaluation preparation error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
