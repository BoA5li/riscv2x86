#!/usr/bin/env python3
"""Inventory and qualify L3 intent from captured reports and explicit review."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_original_pipeline as original
from riscv2x86_py.l3_intent_requirements import classify_l3_requirements
from riscv2x86_py.l3_scoped_policy import POLICY, SUPPORTED, select

from prepare_gmp_evaluation import PLAN, RUN, context_result, frozen_input, index, occurrence_key

INVENTORY = 'riscv2x86.l3-qualification-inventory.v1'
REVIEW = 'riscv2x86.l3-qualification-review.v1'
RESULT = 'riscv2x86.l3-qualification-result.v1'
QUALIFICATION_POLICY = 'declared-obligation-and-translation-impact.v1'
RUN_SCHEMA = 'riscv2x86.native-original-run.v1'


def pinned(ref, schema, identity):
    snapshot, data = frozen_input(ref['path'], schema, identity)
    if snapshot != ref:
        raise ValueError('L3 evidence reference changed: ' + ref['path'])
    return data


def materialization(record):
    ref = record['originalRun']
    if ref is None:
        return None
    run = pinned(ref, RUN_SCHEMA, 'originalRunIdentity')
    translated = pinned(run['translation'], original.TRANSLATED, 'originalTranslationIdentity')
    prepared = pinned(run['input'], original.PREPARED, 'originalInputIdentity')
    if (run['bundle'] != record['task']['bindingBundle'] or prepared['bundle'] != run['bundle']
            or translated['input'] != run['input'] or translated['report'] != record['translatedReport']
            or run['originalCandidateRouteComplete'] is not True):
        raise ValueError('L3 translation receipt subject mismatch')
    d.verify_snapshots([run['bundle'], prepared['source'], translated['report'], translated['candidateManifest']])
    manifest = d.read(translated['candidateManifest']['path'])
    target = d.snapshot(Path(run['translation']['path']).parent / 'candidate-staging/input.i')
    digests = {(e['beforeFileDigest'], e['afterFileDigest']) for e in manifest['edits']
               if e['relativePath'] == 'input.i'}
    if (manifest['manifestId'] != translated['candidateManifestIdentity']
            or manifest['translatedReportDigest'] != translated['report']['digest']
            or digests != {(prepared['source']['digest'], target['digest'])}):
        raise ValueError('L3 materialized candidate does not match the translation receipt')
    return {'translationRun': ref, 'preparedInput': run['input'],
            'candidateManifest': translated['candidateManifest'],
            'source': prepared['source'], 'target': target, 'report': translated['report']}


def subjects(roster, progress_paths):
    roster_ref, plan = frozen_input(roster, PLAN, 'rosterIdentity')
    tasks = index(plan['contexts'], lambda item: item['contextIdentity'])
    rows = {occurrence_key(item): {**item, 'translationOutcome': 'not_scheduled'}
            for task in tasks.values() for item in task['instances']}
    if len(rows) != sum(plan['readyCounts'].values()):
        raise ValueError('L3 roster has duplicate candidate identities')
    progress_refs = {}
    for path in progress_paths:
        ref, progress = frozen_input(path, RUN, 'translationBatchIdentity')
        route = progress.get('selectedRoute')
        if progress['roster'] != roster_ref or route not in ('shared', 'static') or route in progress_refs:
            raise ValueError('Supply one translation progress file per selected route for the same roster')
        progress_refs[route] = ref
        records = index(progress['contexts'], lambda item: item['task']['contextIdentity'])
        selected_contexts = set(progress.get('selectedContexts', ()))
        for cid, record in records.items():
            task = tasks[cid]
            if (not any(item['route'] == route for item in task['instances'])
                    or selected_contexts and cid not in selected_contexts
                    or record != context_result(task, record['translatedReport'],
                                                record['originalRun'], record['failure'])):
                raise ValueError('L3 context differs from its frozen translation record: ' + cid)
            evidence = materialization(record)
            by_binding = {}
            if record['translatedReport'] is not None:
                report = d.read(record['translatedReport']['path'])
                requirements = classify_l3_requirements(report).requirements
                by_binding = index(
                    [(finding, select(requirement)) for finding, requirement in
                     zip(report['findings'], requirements, strict=True) if finding.get('physicalEditBinding')],
                    lambda pair: pair[0]['physicalEditBinding']['instanceBindingIdentity'])
                d.verify_snapshot(record['translatedReport'])
            for candidate in record['instances']:
                if candidate['route'] != route:
                    continue
                value = dict(candidate)
                binding = by_binding.get(candidate['instanceBindingIdentity'])
                if binding:
                    finding, intent = binding
                    fragment = finding.get('fragment') or {}
                    if fragment.get('id') != candidate['fragmentId']:
                        raise ValueError('L3 finding and candidate fragment identities differ')
                    value.update(evidence=evidence,
                                 asmText=fragment.get('rawAsmText', ''),
                                 sourceExcerpt=finding.get('rawSourceText', ''),
                                 recordedIntent=intent,
                                 hasIntentProfile=finding.get('l3IntentProfile') is not None,
                                 hasIntentReceipt=finding.get('l3IntentReceipt') is not None)
                rows[occurrence_key(candidate)] = value
    d.verify_snapshots([roster_ref, *progress_refs.values()])
    entries = [d.seal(row, 'subjectIdentity') for _, row in sorted(rows.items())]
    return d.seal({'schemaVersion': INVENTORY, 'policy': POLICY,
                   'roster': roster_ref, 'translationProgress': progress_refs, 'subjects': entries},
                  'inventoryIdentity')


def template(inventory):
    return {'schemaVersion': REVIEW, 'inventoryIdentity': inventory['inventoryIdentity'],
            'reviews': [
                {'subjectIdentity': row['subjectIdentity'], 'reviewer': '', 'boundary': '',
                 'dimensions': {dimension: {'decision': 'unreviewed'} for dimension in sorted(SUPPORTED)},
                 'translationImpact': {},
                 'reachability': {'decision': 'unreviewed'}}
                for row in inventory['subjects'] if row.get('evidence') and row['translationOutcome'] == 'emitted'
            ]}


def reviewed_dimensions(review):
    if (set(review) - {'reachability', 'translationImpact'} != {
            'subjectIdentity', 'reviewer', 'boundary', 'dimensions'}
            or not isinstance(review['reviewer'], str) or not isinstance(review['boundary'], str)
            or not isinstance(review['dimensions'], dict) or set(review['dimensions']) != SUPPORTED):
        raise ValueError('Malformed L3 review or incomplete dimension list')
    dimensions = review['dimensions']
    for decision in dimensions.values():
        if decision == {'decision': 'unreviewed'}:
            continue
        if not isinstance(decision, dict):
            raise ValueError('Malformed L3 dimension review')
        kind = decision.get('decision')
        required = {'decision', 'basis', 'evidence'}
        if kind == 'required':
            required.add('obligation')
        if (kind not in ('required', 'not_required') or set(decision) != required
                or any(not isinstance(review[k], str) or not review[k].strip() for k in ('reviewer', 'boundary'))
                or not isinstance(decision['basis'], str) or not decision['basis'].strip()
                or not isinstance(decision['evidence'], list) or not decision['evidence']
                or kind == 'required' and (not isinstance(decision['obligation'], str)
                                           or not decision['obligation'].strip())):
            raise ValueError('L3 dimension decision needs reviewer, boundary and bound evidence')
        d.verify_snapshots(decision['evidence'])
    return dimensions


def reviewed_impact(subject, review):
    impacts = review.get('translationImpact', {})
    if not isinstance(impacts, dict) or set(impacts) - SUPPORTED:
        raise ValueError('Malformed L3 translation impact review')
    paired = [subject['evidence'][side] for side in ('source', 'target')]
    for impact in impacts.values():
        if impact == {'decision': 'unreviewed'}:
            continue
        if (not isinstance(impact, dict)
                or set(impact) - {'reviewer'} != {
                    'decision', 'basis', 'observationBoundary', 'evidence'}
                or impact['decision'] not in ('possible', 'excluded')
                or not all(review[key].strip() for key in ('reviewer', 'boundary'))
                or any(not isinstance(impact[key], str) or not impact[key].strip()
                       for key in ('basis', 'observationBoundary'))
                or ('reviewer' in impact and (not isinstance(impact['reviewer'], str)
                                               or not impact['reviewer'].strip()))
                or not isinstance(impact['evidence'], list)
                or not all(ref in impact['evidence'] for ref in paired)
                or not any(ref not in paired for ref in impact['evidence'])):
            raise ValueError('L3 impact needs a reviewer, observation boundary, bound source and '
                             'target, and supporting evidence beyond the pair')
        d.verify_snapshots(impact['evidence'])
    return impacts


def reviewed_reachability(subject, review):
    decision = review.get('reachability', {'decision': 'unreviewed'})
    if decision == {'decision': 'unreviewed'}:
        return None
    if (not isinstance(decision, dict) or set(decision) != {'decision', 'source', 'target'}
            or decision['decision'] != 'unreachable_in_both'
            or not all(review[key].strip() for key in ('reviewer', 'boundary'))):
        raise ValueError('L3 reachability review needs a reviewer, boundary and a paired decision')
    for side in ('source', 'target'):
        detail = decision[side]
        if (not isinstance(detail, dict) or set(detail) != {'basis', 'artifact'}
                or not isinstance(detail['basis'], str) or not detail['basis'].strip()
                or detail['artifact'] != subject['evidence'][side]):
            raise ValueError(f'L3 reachability review needs the bound {side} artifact and a rationale')
        d.verify_snapshot(detail['artifact'])
    return decision


def classify(subject, review):
    recorded = subject.get('recordedIntent', {})
    output = {k: subject[k] for k in ('subjectIdentity', 'occurrenceIdentity', 'contextIdentity', 'route')}
    output.update(recordedIntent=recorded, fragmentId=subject.get('fragmentId'),
                  translationOutcome=subject['translationOutcome'])
    if not subject.get('evidence') or subject['translationOutcome'] != 'emitted':
        if review is not None:
            raise ValueError('Cannot review a candidate without bound source and target artifacts')
        return dict(output, status='applicability_inconclusive', reason='bound_candidate_unavailable')
    dimensions = reviewed_dimensions(review) if review else {}
    impacts = reviewed_impact(subject, review) if review else {}
    reachability = reviewed_reachability(subject, review) if review else None
    required = {k for k, v in dimensions.items() if v['decision'] == 'required'}
    ruled_out = {k for k, v in dimensions.items() if v['decision'] == 'not_required'}
    possible = {k for k, v in impacts.items() if v['decision'] == 'possible'}
    excluded = {k for k, v in impacts.items() if v['decision'] == 'excluded'}
    declared = {row['dimension'] for row in recorded.get('requiredProperties', [])}
    eligible = required & possible
    pending = SUPPORTED - (eligible | excluded | ruled_out)
    if reachability and (required or declared or possible or recorded.get('status') == 'required'):
        status, reason = 'applicability_inconclusive', 'reachability_conflicts_with_required_intent'
    elif reachability:
        status, reason = 'not_applicable', 'review_established_unreachable_in_both'
        pending.clear()
    elif declared & ruled_out or (required and recorded.get('status') in ('not_applicable', 'outside_scope')):
        status, reason = 'applicability_inconclusive', 'recorded_intent_conflicts_with_review'
    elif eligible:
        status, reason = 'eligible', 'review_established_obligation_and_translation_impact'
    elif not pending:
        status, reason = 'not_applicable', (
            'review_ruled_out_all_in_scope_dimensions' if ruled_out == SUPPORTED else
            'review_ruled_out_all_in_scope_obligations_or_impacts')
    elif required & pending:
        status, reason = 'applicability_inconclusive', 'translation_impact_review_required'
    else:
        status, reason = 'applicability_inconclusive', (
            'dimension_review_incomplete' if ruled_out else
            'intent_review_required' if subject.get('hasIntentProfile') else 'intent_declaration_missing')
    if reachability:
        output['reviewedReachability'] = reachability
    return dict(output, status=status, reason=reason,
                reviewComplete=not pending and status != 'applicability_inconclusive',
                requiredDimensions=sorted(required), eligibleDimensions=sorted(eligible)
                if status == 'eligible' else [], pendingDimensions=sorted(pending),
                reviewedTranslationImpact=impacts, reviewedDimensions=dimensions,
                reviewer=review['reviewer'] if review else None,
                boundary=review['boundary'] if review else None)


def assess(path, review_path=None):
    ref, inventory = frozen_input(path, INVENTORY, 'inventoryIdentity')
    rebuilt = subjects(inventory['roster']['path'],
                       [r['path'] for r in inventory['translationProgress'].values()])
    if rebuilt != inventory:
        raise ValueError('L3 inventory changed since the review began')
    entries = index(inventory['subjects'], lambda row: row['subjectIdentity'])
    review_ref, reviews = None, {}
    if review_path is not None:
        review_ref = d.snapshot(review_path)
        payload = d.read(review_ref['path'])
        if (set(payload) != {'schemaVersion', 'inventoryIdentity', 'reviews'}
                or payload['schemaVersion'] != REVIEW
                or payload['inventoryIdentity'] != inventory['inventoryIdentity']):
            raise ValueError('Review belongs to a different L3 inventory')
        reviews = index(payload['reviews'], lambda row: row['subjectIdentity'])
        if reviews.keys() - entries.keys():
            raise ValueError('Review includes an unknown L3 candidate identity')
    results = [classify(row, reviews.get(key)) for key, row in entries.items()]
    d.verify_snapshots([ref, *([review_ref] if review_ref else [])])
    routes = {route: dict(Counter(r['status'] for r in results if r['route'] == route))
              for route in sorted({r['route'] for r in results})}
    return d.seal({'schemaVersion': RESULT, 'policy': QUALIFICATION_POLICY,
                   'inventory': ref, 'review': review_ref,
                   'statusCountsByRoute': routes,
                   'reasonCounts': dict(Counter(r['reason'] for r in results)),
                   'observationExecuted': False, 'semanticApproval': False, 'candidates': results},
                  'qualificationIdentity')


def write(path, value):
    with path.open('x', encoding='utf-8') as out:
        json.dump(value, out, indent=2, ensure_ascii=False)
        out.write('\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest='action', required=True)
    collect = actions.add_parser('inventory')
    collect.add_argument('--roster', type=Path, required=True)
    collect.add_argument('--progress', type=Path, action='append', required=True)
    collect.add_argument('--output', type=Path, required=True)
    check = actions.add_parser('qualify')
    check.add_argument('--inventory', type=Path, required=True)
    review_input = check.add_mutually_exclusive_group()
    review_input.add_argument('--review', type=Path)
    review_input.add_argument('--prior-qualification', type=Path)
    check.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == 'inventory':
            inventory = subjects(args.roster, args.progress)
            args.output.mkdir()
            write(args.output / 'inventory.json', inventory)
            write(args.output / 'review-template.json', template(inventory))
            print(json.dumps(dict(Counter(r['route'] for r in inventory['subjects']))))
        else:
            review = args.review
            prior_refs = []
            if args.prior_qualification:
                prior_ref, prior = frozen_input(
                    args.prior_qualification, RESULT, 'qualificationIdentity')
                prior_refs.append(prior_ref)
                if prior['inventory'] != d.snapshot(args.inventory):
                    raise ValueError('Prior qualification belongs to a different inventory')
                if prior['review']:
                    d.verify_snapshot(prior['review'])
                    prior_refs.append(prior['review'])
                    review = prior['review']['path']
            report = assess(args.inventory, review)
            d.verify_snapshots(prior_refs)
            write(args.output, report)
            print(json.dumps(report['statusCountsByRoute']))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'L3 qualification error: {exc}', file=sys.stderr)
        return 2
    print(args.output.resolve())
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
