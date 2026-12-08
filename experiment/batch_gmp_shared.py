#!/usr/bin/env python3
"""Run and summarize checked shared-library GMP evaluation contexts."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from tempfile import mkdtemp
from types import SimpleNamespace

from evaluate_gmp_shared import SCHEMA as FORMAL, cases_from, evaluate_context
from prepare_gmp_evaluation import PLAN, RUN, context_result, frozen_input, index, occurrence_key
from qualify_gmp_campaign import EVIDENCE_ERRORS, deployment as d
from qualify_gmp_instances import checked_receipt

from riscv2x86_py.native_original_corpus import lock
from riscv2x86_py.project_acquisition import StageFailure, publish_checked
from riscv2x86_py.verification_session import session

SCHEMA = 'riscv2x86.gmp-shared-formal-batch.v1'
RECORD = 'riscv2x86.gmp-shared-formal-batch-context.v1'
LEVELS = ('L0', 'L1', 'L2', 'L3')


def task_id(task):
    return task['contextIdentity']


def shared_instances(task):
    return {occurrence_key(row) for row in task['instances'] if row['route'] == 'shared'}


def translation_index(roster, progress):
    tasks = index(roster['contexts'], task_id)
    records = index(progress['contexts'], lambda row: task_id(row['task']))
    for cid, row in records.items():
        if tasks.get(cid) != row['task']:
            raise ValueError('GMP_SHARED_BATCH_TRANSLATION_TASK_MISMATCH')
    return records


def project_rows(task, translation, formal):
    expected = shared_instances(task)
    translated = index(translation['instances'], occurrence_key) if translation else {}
    evaluated = index(formal['instances'], occurrence_key) if formal else {}
    if formal and evaluated.keys() != expected:
        raise ValueError('GMP_SHARED_BATCH_FORMAL_ROSTER_MISMATCH')
    rows = []
    for key in sorted(expected):
        item = evaluated.get(key)
        if item and any(item[k] != translated[key][k] for k in ('fragmentId', 'translationOutcome')):
            raise ValueError('GMP_SHARED_BATCH_FORMAL_FRAGMENT_MISMATCH')
        rows.append(item or {
            'occurrenceIdentity': key[0], 'contextIdentity': key[1],
            'translationOutcome': translated.get(key, {}).get('translationOutcome', 'not_scheduled'),
            'fragmentId': translated.get(key, {}).get('fragmentId'),
            'formalAttempts': [], 'l3Routing': None,
        })
    return rows


def layer_status(row, level):
    attempts = row['formalAttempts']
    states = {next((layer['status'] for layer in attempt['layers'] if layer['level'] == level), 'not_run')
              for attempt in attempts}
    if states - {'not_run'}:
        return next(iter(states)) if len(states) == 1 else 'mixed'
    if level == 'L3':
        routing = (row['l3Routing'] or {}).get('status')
        if routing in ('not_applicable', 'outside_scope'):
            return 'not_applicable'
        if routing == 'inconclusive':
            return 'applicability_inconclusive'
    return 'not_run'


def summarize(rows):
    return {
        'translationOutcomeCounts': dict(Counter(row['translationOutcome'] for row in rows)),
        'formalLayerStatusCounts': {
            level: dict(Counter(layer_status(row, level) for row in rows)) for level in LEVELS
        },
        'l1CanonicalInstructionCoverageCounts': dict(Counter(
            'verified' if row['formalAttempts'] and all(
                attempt.get('l1CanonicalInstructionCoverageVerified') is True
                for attempt in row['formalAttempts']
            ) else 'not_verified' if any(
                layer['level'] == 'L1' for attempt in row['formalAttempts'] for layer in attempt['layers']
            ) else 'not_run'
            for row in rows)),
    }


def load_result(path, config, translation, task):
    record = checked_receipt(path, schema=RECORD, identity_key='batchContextIdentity')
    if (record['settings'] != config or record['contextIdentity'] != task_id(task)
            or record['translationIdentity'] != translation['contextResultIdentity']):
        raise ValueError('GMP_SHARED_BATCH_CONTEXT_CHECKPOINT_CHANGED')
    if record['formal']:
        ref, formal = frozen_input(record['formal']['path'], FORMAL, 'sharedResultIdentity')
        if (ref != record['formal'] or formal['roster'] != config['roster']
                or formal['caseProfile'] != config['caseProfile'] or record['failure'] is not None):
            raise ValueError('GMP_SHARED_BATCH_FORMAL_CHECKPOINT_CHANGED')
        d.verify_snapshots([formal['evaluation'], formal['translationProgress'], *formal['historicalCaseReferences']])
        return record, formal
    if record['failure'] is None:
        raise ValueError('GMP_SHARED_BATCH_CONTEXT_OUTCOME_REQUIRED')
    return record, None


def batch(args):
    roster_ref, roster = frozen_input(args.roster, PLAN, 'rosterIdentity')
    progress_ref, progress = frozen_input(args.translation_progress, RUN, 'translationBatchIdentity')
    if progress['roster'] != roster_ref:
        raise ValueError('GMP_SHARED_BATCH_TRANSLATION_ROSTER_MISMATCH')
    translated = translation_index(roster, progress)
    tasks = [task for task in roster['contexts'] if shared_instances(task)]
    total = sum(len(shared_instances(task)) for task in tasks)
    if total != roster['readyCounts']['shared']:
        raise ValueError('GMP_SHARED_BATCH_READY_COUNT_MISMATCH')
    case_ref = d.snapshot(args.case_profile)
    _, _, historical_refs = cases_from(case_ref['path'], args.test_entry)
    tools = Path(__file__).resolve().parent
    config = {'roster': roster_ref, 'caseProfile': case_ref, 'historicalCaseReferences': historical_refs,
              'testEntry': args.test_entry, 'l3Registry': d.snapshot(args.l3_registry) if args.l3_registry else None,
              'tools': [d.snapshot(tools / name) for name in
                        ('batch_gmp_shared.py', 'evaluate_gmp_shared.py', 'gmp_shared_plan.py')]}
    root = args.output.resolve()
    root.mkdir(exist_ok=args.resume)
    with lock(root):
        settings = root / 'settings.json'
        if args.resume:
            if d.read(settings) != config:
                raise ValueError('GMP_SHARED_BATCH_SETTINGS_CHANGED')
        else:
            with settings.open('x', encoding='utf-8') as stream:
                json.dump(config, stream)
        rows, context_rows = [], []
        started = 0
        for number, task in enumerate(tasks, 1):
            cid = task_id(task)
            translation = translated.get(cid)
            folder = root / f'context-{number:04}'
            checkpoint = folder / 'checkpoint.json'
            formal = None
            failure = None
            status = 'translation_not_scheduled'
            if translation:
                if translation != context_result(task, translation['translatedReport'],
                                                 translation['originalRun'], translation['failure']):
                    raise ValueError('GMP_SHARED_BATCH_TRANSLATION_RESULT_MISMATCH')
                if not translation['originalRun']:
                    status = 'translation_incomplete'
                    failure = translation['failure']
            if checkpoint.exists():
                if not translation or not translation['originalRun']:
                    raise ValueError('GMP_SHARED_BATCH_PROGRESS_OMITS_RECORDED_CONTEXT')
                record, formal = load_result(checkpoint, config, translation, task)
                failure = record['failure']
                status = 'evaluation_recorded' if formal else 'evaluation_blocked'
            elif translation and translation['originalRun']:
                status = 'evaluation_not_scheduled'
                if args.max_contexts is None or started < args.max_contexts:
                    started += 1
                    folder.mkdir(exist_ok=True)
                    work = Path(mkdtemp(prefix='attempt-', dir=folder)) / 'formal'
                    local = SimpleNamespace(case_profile=args.case_profile, test_entry=args.test_entry,
                                            output=work, l3_registry=args.l3_registry)
                    print(f'GMP shared evaluation {number}/{len(tasks)} {cid}', flush=True)
                    formal_ref = None
                    try:
                        with session():
                            path, formal = evaluate_context(local, roster_ref, roster, progress_ref, translation)
                        formal_ref = d.snapshot(path)
                        status = 'evaluation_recorded'
                    except EVIDENCE_ERRORS + (StageFailure, RuntimeError) as exc:
                        failure = {'type': type(exc).__name__, 'detail': str(exc), 'directory': str(work)}
                        status = 'evaluation_blocked'
                    checkpoint_body = d.seal({
                        'schemaVersion': RECORD, 'settings': config, 'contextIdentity': cid,
                        'translationIdentity': translation['contextResultIdentity'],
                        'formal': formal_ref, 'failure': failure,
                    }, 'batchContextIdentity')
                    publish_checked(checkpoint, checkpoint_body,
                                    lambda path: load_result(path, config, translation, task))
            rows.extend(project_rows(task, translation, formal))
            context_rows.append({'contextIdentity': cid, 'status': status, 'failure': failure,
                                 'checkpoint': d.snapshot(checkpoint) if checkpoint.exists() else None})

        index(rows, occurrence_key)
        d.verify_snapshots([roster_ref, progress_ref, case_ref, *historical_refs, *config['tools']])
        if config['l3Registry']:
            d.verify_snapshot(config['l3Registry'])
        result = d.seal({
            'schemaVersion': SCHEMA, 'settings': config, 'translationProgress': progress_ref,
            'candidateCount': total, 'contextCount': len(tasks),
            'contextStatusCounts': dict(Counter(row['status'] for row in context_rows)),
            **summarize(rows), 'contexts': context_rows, 'instances': rows,
        }, 'batchResultIdentity')
        path = Path(mkdtemp(prefix='summary-', dir=root)) / 'progress.json'
        publish_checked(path, result, lambda file: checked_receipt(file, schema=SCHEMA,
                                                                 identity_key='batchResultIdentity'))
    return path, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('roster', 'translation-progress', 'case-profile', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--test-entry', required=True)
    parser.add_argument('--l3-registry', type=Path)
    parser.add_argument('--max-contexts', type=int)
    parser.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    if args.max_contexts is not None and args.max_contexts < 1:
        parser.error('--max-contexts must be positive')
    try:
        path, report = batch(args)
        print(json.dumps({k: v for k, v in report.items() if k.endswith(('Count', 'Counts'))}))
        print(path)
        return 3 if report['contextStatusCounts'].get('evaluation_blocked') else 0
    except EVIDENCE_ERRORS + (StageFailure,) as exc:
        print(f'GMP shared batch error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
