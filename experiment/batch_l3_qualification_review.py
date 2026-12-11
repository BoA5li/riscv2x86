#!/usr/bin/env python3
"""Group pending L3 instances and replay explicitly scoped group reviews."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import review_gmp_l3_qualification as audit


def pending_groups(inventory, qualification, source_root):
    subjects = audit.index(inventory['subjects'], lambda row: row['subjectIdentity'])
    results = audit.index(qualification['candidates'], lambda row: row['subjectIdentity'])
    if subjects.keys() != results.keys():
        raise ValueError('L3 qualification and inventory subjects differ')

    reports, sources = {}, {}
    groups = defaultdict(list)
    blocked = []
    for key, result in results.items():
        if result['status'] != 'applicability_inconclusive':
            continue
        subject = subjects[key]
        evidence = subject.get('evidence')
        if not evidence or subject['translationOutcome'] != 'emitted':
            blocked.append({'subjectIdentity': key, 'reason': 'bound_candidate_unavailable'})
            continue
        ref = evidence['report']
        path = ref['path']
        if path not in reports:
            audit.d.verify_snapshot(ref)
            findings = audit.d.read(path)['findings']
            reports[path] = (ref, audit.index(
                [item for item in findings if item.get('physicalEditBinding')],
                lambda item: item['physicalEditBinding']['instanceBindingIdentity'],
            ))
        saved_ref, findings = reports[path]
        finding = findings[subject['instanceBindingIdentity']]
        fragment = finding['fragment']
        if ref != saved_ref or fragment['id'] != subject['fragmentId']:
            raise ValueError(f'L3 finding differs from the bound subject: {key}')
        function = fragment.get('enclosingFunction')
        if not function:
            blocked.append({'subjectIdentity': key, 'reason': 'enclosing_function_unavailable'})
            continue
        file, line, column = fragment['id'].rsplit(':', 2)
        relative = Path(file).resolve(strict=True).relative_to(source_root).as_posix()
        if relative not in sources:
            source, content = audit.d.snapshot_content(source_root / relative)
            sources[relative] = (source, content.raw.decode(errors='replace').splitlines())
        groups[relative, function].append({
            'subjectIdentity': key, 'contextIdentity': subject['contextIdentity'],
            'occurrenceIdentity': subject['occurrenceIdentity'], 'route': subject['route'],
            'line': int(line), 'column': int(column), 'evidence': evidence,
            'reason': result['reason'], 'recordedIntent': result.get('recordedIntent'),
        })

    output = []
    for (file, function), members in sorted(groups.items()):
        source, lines = sources[file]
        locations = sorted({item['line'] for item in members})
        if not 1 <= locations[0] <= locations[-1] <= len(lines):
            raise ValueError(f'L3 source location outside file: {file}')
        selected = set(range(1, min(24, len(lines)) + 1))
        for line in locations:
            selected.update(range(max(1, line - 8), min(len(lines), line + 8) + 1))
        output.append({
            'sourceFile': file, 'source': source, 'enclosingFunction': function,
            'subjectIdentities': sorted(item['subjectIdentity'] for item in members),
            'routeCounts': dict(Counter(item['route'] for item in members)),
            'candidates': members,
            'sourceExcerpt': [{'line': n, 'text': lines[n - 1]} for n in sorted(selected)],
        })
    return output, blocked


def expand(inventory, old_review, groups, group_review, additional_evidence=()):
    if (old_review['schemaVersion'] != audit.REVIEW
            or old_review['inventoryIdentity'] != inventory['inventoryIdentity']):
        raise ValueError('Previous review belongs to a different inventory')
    reviews = audit.index(old_review['reviews'], lambda row: row['subjectIdentity'])
    indexed = audit.index(groups, lambda row: (row['sourceFile'], row['enclosingFunction']))
    touched = set()
    for decision in group_review['groups']:
        key = decision['sourceFile'], decision['enclosingFunction']
        group = indexed[key]
        members = decision['subjectIdentities']
        scope = set(members)
        if (not scope or len(scope) != len(members)
                or not scope.issubset(group['subjectIdentities']) or touched & scope):
            raise ValueError(f'Group review has stale, duplicate or unbound instances: {key}')
        proposed = decision['dimensions']
        proposed_impact = decision.get('translationImpact', {})
        unknown = (set(proposed) | set(proposed_impact)) - audit.SUPPORTED
        if unknown:
            raise ValueError(f'Unknown L3 review dimensions: {sorted(unknown)}')
        if not any(detail['decision'] != 'unreviewed'
                   for detail in [*proposed.values(), *proposed_impact.values()]):
            raise ValueError(f'Group review contains no decisions: {key}')
        if any(detail['decision'] != 'unreviewed' for detail in proposed_impact.values()
               ) and not additional_evidence:
            raise ValueError(f'Group impact review needs explicit supporting evidence: {key}')
        for subject in group['candidates']:
            identity = subject['subjectIdentity']
            if identity not in scope:
                continue
            previous = reviews.get(identity, {})
            evidence = [group['source'], *(subject['evidence'][name]
                        for name in ('source', 'target', 'report')), *additional_evidence]
            dimensions = dict(previous.get('dimensions', {}))
            impacts = dict(previous.get('translationImpact', {}))
            for dimension in sorted(audit.SUPPORTED):
                dimensions.setdefault(dimension, {'decision': 'unreviewed'})
                detail = proposed.get(dimension, {'decision': 'unreviewed'})
                if detail['decision'] != 'unreviewed':
                    if dimensions[dimension]['decision'] != 'unreviewed':
                        raise ValueError(f'Group review would overwrite a contract decision: {identity}')
                    dimensions[dimension] = dict(detail, evidence=evidence)
                impact = proposed_impact.get(dimension, {'decision': 'unreviewed'})
                if impact['decision'] != 'unreviewed':
                    if impacts.get(dimension, {}).get('decision', 'unreviewed') != 'unreviewed':
                        raise ValueError(f'Group review would overwrite an impact decision: {identity}')
                    impacts[dimension] = dict(impact, reviewer=group_review['reviewer'],
                                              evidence=[subject['evidence'][name]
                                                        for name in ('source', 'target')]
                                              + list(additional_evidence))
            reviews[identity] = dict(
                previous, subjectIdentity=identity,
                reviewer=previous.get('reviewer') or group_review['reviewer'],
                boundary=previous.get('boundary') or decision['boundary'],
                dimensions=dimensions, translationImpact=impacts)
            touched.add(identity)
    return dict(old_review, reviews=list(reviews.values())), touched


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--prior-qualification', required=True, type=Path)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--group-review', type=Path)
    parser.add_argument('--additional-evidence', action='append', default=[], type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        inventory_ref, inventory = audit.frozen_input(
            args.inventory, audit.INVENTORY, 'inventoryIdentity')
        prior_ref, prior = audit.frozen_input(
            args.prior_qualification, audit.RESULT, 'qualificationIdentity')
        if prior['inventory'] != inventory_ref:
            raise ValueError('Prior qualification belongs to a different inventory')
        source_root = args.source_root.resolve(strict=True)
        old_ref = prior['review']
        if old_ref:
            audit.d.verify_snapshot(old_ref)
        qualification = prior
        migrated = prior['policy'] != audit.QUALIFICATION_POLICY
        if migrated:
            qualification = audit.assess(args.inventory, old_ref['path'] if old_ref else None)
        groups, blocked = pending_groups(inventory, qualification, source_root)
        args.output.mkdir()
        touched = set()
        if args.group_review:
            if old_ref:
                old = audit.d.read(old_ref['path'])
                audit.d.verify_snapshot(old_ref)
            else:
                old = {'schemaVersion': audit.REVIEW,
                       'inventoryIdentity': inventory['inventoryIdentity'], 'reviews': []}
            review, touched = expand(inventory, old, groups, audit.d.read(args.group_review),
                                     [audit.d.snapshot(path) for path in args.additional_evidence])
            review_path = args.output / 'review.json'
            audit.write(review_path, review)
            qualification = audit.assess(args.inventory, review_path)
            groups, blocked = pending_groups(inventory, qualification, source_root)
        if args.group_review or migrated:
            audit.write(args.output / 'qualification.json', qualification)
        audit.d.verify_snapshots([inventory_ref, prior_ref, *([old_ref] if old_ref else [])])
        counts = Counter(row['status'] for row in qualification['candidates'])
        summary = {'expanded': len(touched), 'statusCounts': dict(counts),
                   'pendingGroups': len(groups), 'ungroupedPending': len(blocked)}
        audit.write(args.output / 'pending-groups.json', {
            'inventoryIdentity': inventory['inventoryIdentity'],
            'qualificationIdentity': qualification['qualificationIdentity'],
            'summary': summary, 'groups': groups, 'ungrouped': blocked,
        })
        audit.write(args.output / 'group-review-template.json', {
            'reviewer': '',
            'groups': [{**{key: group[key] for key in
                           ('sourceFile', 'enclosingFunction', 'subjectIdentities')},
                        'boundary': '', 'dimensions': {}, 'translationImpact': {}}
                       for group in groups],
        })
        print(json.dumps(summary))
        print(args.output.resolve())
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'L3 group review error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
