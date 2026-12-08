#!/usr/bin/env python3
"""Evaluate an already translated shared-library GMP context with original validators."""
import argparse
import json
from pathlib import Path
import sys

from gmp_shared_plan import derive, validate
from prepare_gmp_evaluation import PLAN, RUN, context_result, frozen_input
from qualify_gmp_campaign import EVIDENCE_ERRORS, deployment as d

from riscv2x86_py import native_original_applicability as applicability
from riscv2x86_py import native_original_evaluation as original_evaluation
from riscv2x86_py import native_original_pipeline as original
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py.project_acquisition import StageFailure, publish_checked
from riscv2x86_py.verification_session import session

SCHEMA = 'riscv2x86.gmp-shared-formal-result.v1'


def select(roster, progress, context_id):
    tasks = {row['contextIdentity']: row for row in roster['contexts']}
    rows = []
    for record in progress['contexts']:
        task = record['task']
        cid = task['contextIdentity']
        if tasks.get(cid) != task:
            raise ValueError('GMP_SHARED_TRANSLATION_TASK_MISMATCH')
        if context_id and context_id != cid:
            continue
        if record['originalRun'] and any(i['route'] == 'shared' for i in task['instances']):
            rows.append(record)
    if not rows:
        raise ValueError('GMP_SHARED_COMPLETED_TRANSLATION_REQUIRED')
    return rows[0] if not context_id else project.unique(rows, 'GMP_SHARED_DUPLICATE_TRANSLATION')


def cases_from(path, entry_name):
    rows = d.read(path)
    value = project.unique(rows, 'GMP_SHARED_SINGLE_CASE_PROFILE_REQUIRED')
    qemu = value['qemu']
    d.verify_snapshot(qemu)
    original_config = d.snapshot(value['configurationPath'])
    plan = d.read(original_config['path'])
    plan = plan.get('basePlan', plan)
    target = plan['targetPlan']
    d.verify_snapshot(target)
    original_entry = d.read(target['path'])['entry']['originalOutput']['path']
    if (Path(original_entry).name != entry_name
            or any(plan[key] != value[key] for key in ('qemu', 'runtimePrefix', 'timeoutSeconds', 'cases'))):
        raise ValueError('GMP_SHARED_HISTORICAL_CASE_PROFILE_MISMATCH')
    return value, project.validate_cases(value['cases']), [original_config, target]


def source_paths(qualification):
    refs = qualification['captureReferences']['source']
    d.verify_snapshots(refs)
    return list(dict.fromkeys(ref['path'] for ref in refs))


def results_for(record, result, routing):
    attempts = {}
    for attempt in result['facts']['attempts']:
        attempts.setdefault(attempt['fragmentId'], []).append(attempt)
    scopes = {row['fragmentId']: row for row in routing.get('fragmentDecisions', [])
              if row.get('fragmentId')}
    rows = []
    for instance in record['instances']:
        if instance['route'] != 'shared':
            continue
        fragment = instance['fragmentId']
        rows.append({
            'occurrenceIdentity': instance['occurrenceIdentity'],
            'contextIdentity': instance['contextIdentity'], 'fragmentId': fragment,
            'translationOutcome': instance['translationOutcome'],
            'formalAttempts': [{
                'attemptArtifactId': a['attemptArtifactId'], 'status': a['status'],
                'layers': a['layers'], 'l3ScopeDecision': a.get('l3ScopeDecision'),
                'l1CanonicalInstructionCoverageVerified': (
                    (a.get('obligationAssessment') or {}).get('canonicalInstructionCoverageVerified')),
            } for a in attempts.get(fragment, [])],
            'l3Routing': scopes.get(fragment),
        })
    return rows


def evaluate(args):
    roster_ref, roster = frozen_input(args.roster, PLAN, 'rosterIdentity')
    progress_ref, progress = frozen_input(args.translation_progress, RUN, 'translationBatchIdentity')
    if progress['roster'] != roster_ref:
        raise ValueError('GMP_SHARED_TRANSLATION_ROSTER_MISMATCH')
    record = select(roster, progress, args.context)
    return evaluate_context(args, roster_ref, roster, progress_ref, record)


def evaluate_context(args, roster_ref, roster, progress_ref, record):
    task = record['task']
    # Re-derive the reported outcomes before using any report from a batch.
    if record != context_result(task, record['translatedReport'], record['originalRun'], record['failure']):
        raise ValueError('GMP_SHARED_TRANSLATION_RECORD_MISMATCH')
    d.verify_snapshot(roster['campaign'])
    cases_ref = d.snapshot(args.case_profile)
    settings, cases, historical_refs = cases_from(cases_ref['path'], args.test_entry)
    run = original.check_run(record['originalRun']['path'])
    if run['bundle'] != task['bindingBundle']:
        raise ValueError('GMP_SHARED_ORIGINAL_BUNDLE_MISMATCH')
    target = derive(roster['campaign']['path'], task['contextIdentity'])
    if Path(target['entry']['originalOutput']['path']).name != args.test_entry:
        raise ValueError('GMP_SHARED_CASE_TARGET_ENTRY_MISMATCH')
    qualification = d.read(roster['campaign']['path'])
    records = source_paths(qualification)
    from riscv2x86_py.native_dependency_inventory import checked_records
    source_entries = {
        action['observedOutput']['path'] for path in records for action in checked_records(path)['actions']
        if action['actionIdentity'] == target['sourceEntryActionIdentity']
    }
    if Path(project.unique(sorted(source_entries), 'GMP_SHARED_CASE_SOURCE_ENTRY_NOT_UNIQUE')).name != args.test_entry:
        raise ValueError('GMP_SHARED_CASE_SOURCE_ENTRY_MISMATCH')

    root = args.output.resolve()
    root.mkdir()
    target_plan = root / 'target-plan.json'
    publish_checked(target_plan, target, lambda path: validate(
        d.read(path), run['bundle'], target['sourceEntryActionIdentity']))
    spec = root / 'project.json'
    project.freeze(record['originalRun']['path'], target_plan, records, spec,
                   qemu=settings['qemu']['path'], runtime_prefix=settings['runtimePrefix'],
                   cases=cases, source_entry_action=target['sourceEntryActionIdentity'],
                   timeout=settings['timeoutSeconds'])
    applicable = applicability.acquire(spec, root / 'applicability')
    app_path = root / 'applicability/result.json'
    if d.read(app_path) != applicable:
        raise ValueError('GMP_SHARED_APPLICABILITY_CHANGED')
    request = project.request(spec, root / 'contracts', app_path, l3_registry=args.l3_registry)
    evaluated = original_evaluation.acquire(record['originalRun']['path'], request, root / 'evaluation')
    routing = d.read(root / 'contracts/intent-routing.json')
    d.verify_snapshots([roster_ref, progress_ref, cases_ref, *historical_refs])
    validate(target, run['bundle'], target['sourceEntryActionIdentity'])
    report = d.seal({
        'schemaVersion': SCHEMA, 'roster': roster_ref, 'translationProgress': progress_ref,
        'caseProfile': cases_ref, 'historicalCaseReferences': historical_refs,
        'evaluation': d.snapshot(root / 'evaluation/result.json'),
        'evaluationStatus': evaluated['facts']['evaluationStatus'], 'l3Routing': routing['status'],
        'instances': results_for(record, evaluated, routing), 'semanticApproval': False,
    }, 'sharedResultIdentity')
    path = root / 'result.json'
    publish_checked(path, report, lambda p: frozen_input(p, SCHEMA, 'sharedResultIdentity'))
    return path, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('roster', 'translation-progress', 'case-profile', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--test-entry', required=True, help='basename authorized for these cases on both sides')
    parser.add_argument('--context')
    parser.add_argument('--l3-registry')
    args = parser.parse_args()
    try:
        with session():
            path, report = evaluate(args)
        print(json.dumps({k: report[k] for k in ('evaluationStatus', 'l3Routing', 'instances')}))
        print(path)
        return 0
    except EVIDENCE_ERRORS + (StageFailure,) as exc:
        print(f'GMP shared formal evaluation error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
