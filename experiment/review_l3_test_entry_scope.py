#!/usr/bin/env python3
"""Replay reviewed functional-test scope against paired static entry witnesses."""

import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import sys

import batch_gmp_static as static
from plan_gmp_static_followup import qualification_test_name
import screen_l3_associations as screen

d = screen.d
audit = screen.audit
SCHEMA = 'riscv2x86.l3-test-entry-review.v1'
SIDES = ('source', 'target')


def reviewed_path(record, allowed):
    for side in SIDES:
        facts = record['sides'][side]
        if facts['status'] != 'named_test_path_observed' or facts['registeredRootPaths']:
            return False
        path = facts['executablePath']
        if not path or [edge['callee'] for edge in path] != allowed:
            return False
        if [edge['caller'] for edge in path] != ['main', *allowed[:-1]]:
            return False
    return True


def apply(prior, evidence, batch, review, confirm_source):
    screen.require(review['schemaVersion'] == SCHEMA
                   and review['entryEvidenceIdentity'] == evidence['batchEntryEvidenceIdentity'],
                   'Test entry review is bound to different evidence')
    original = screen.index(prior['candidates'], 'subjectIdentity')
    entries = screen.index(review['tests'], 'testEntry')
    contexts = screen.index(batch['contexts'], 'contextIdentity')
    updated = {}
    for record in screen.index(evidence['candidates'], 'subjectIdentity').values():
        old = original[record['subjectIdentity']]
        screen.require(all(old[k] == record[k] for k in (
            'subjectIdentity', 'route', 'contextIdentity', 'fragmentId')),
            'Entry evidence candidate differs from the qualification')
        rule = entries.get(record['testEntry'])
        if not rule or record['route'] != 'static' or old['status'] != 'applicability_inconclusive':
            continue
        path = rule['allowedPaths'].get(record['function'])
        if (not path or path[-1] != record['function'] or record['status'] != 'paired_path_screened'
                or old.get('reason') != 'intent_declaration_missing'
                or old.get('requiredDimensions') or not reviewed_path(record, path)):
            continue
        screen.require(set(rule['notRequired']) == audit.SUPPORTED
                       and all(isinstance(v, str) and v.strip() for v in rule['notRequired'].values())
                       and rule['boundary'].strip() and review['reviewer'].strip(),
                       'Expected explicit review of every L3 dimension')
        ctx = contexts[record['contextIdentity']]
        screen.require(ctx['testEntry'] == record['testEntry']
                       and ctx['L0']['status'] == 'verified'
                       and ctx['L0']['evidenceIdentity'] == d.identity(ctx['builds']),
                       'Static test or build evidence differs')
        images = {}
        for side in SIDES:
            link = record['artifacts'][side]
            screen.require(link['program'] == ctx['builds'][side]['executable']
                           and link['input'] == ctx['builds'][side]['input'],
                           'Candidate witness points to a different linked build')
            images[side] = link['program']
        sources = confirm_source(ctx['qualification'], rule)
        d.verify_snapshots(images.values())
        updated[old['subjectIdentity']] = dict(old, status='not_applicable',
            reason='reviewed_paired_functional_test_scope', reviewComplete=True, pendingDimensions=[],
            testEntryScopeReview={
                'reviewer': review['reviewer'], 'boundary': rule['boundary'],
                'notRequired': rule['notRequired'], 'testEntry': rule['testEntry'],
                'compiledTestSources': sources, 'linkedImages': images, 'path': path,
                'indirectPathsProvenAbsent': False,
            })
    return [updated.get(key, row) for key, row in original.items()], updated


@lru_cache(maxsize=None)
def load_test_qualification(path):
    return audit.frozen_input(path, static.QUALIFICATION, 'qualificationIdentity')


def confirm_source(ref, rule):
    actual, report = load_test_qualification(ref['path'])
    screen.require(actual == ref and qualification_test_name(report) == rule['testEntry']
                   and report['source']['testSourceDigests'] == report['target']['testSourceDigests'],
                   'Test qualification or paired test signatures differ')
    found = {}
    for side in SIDES:
        info = report[side]
        refs = {item['path']: item for item in info['inputs']
                if item['path'].endswith('/' + rule['testSource'])
                and item['digest'] in info['testSourceDigests']}
        screen.require(len(refs) == 1, 'Captured compiled test source is unavailable or ambiguous')
        source = next(iter(refs.values()))
        d.verify_snapshot(source)
        text = Path(source['path']).read_text(encoding='utf-8')
        screen.require(all(token in text for token in rule['requiredSourceMarkers'])
                       and not any(token in text for token in rule['excludedSourceMarkers']),
                       'Captured test source does not match the reviewed functional scope')
        d.verify_snapshot(source)
        found[side] = source
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('prior-qualification', 'entry-evidence', 'test-review', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        prior_ref, prior = audit.frozen_input(args.prior_qualification, audit.RESULT, 'qualificationIdentity')
        ev_ref, evidence = audit.frozen_input(args.entry_evidence, 'riscv2x86.l3-batch-entry-evidence.v1',
                                             'batchEntryEvidenceIdentity')
        rev_ref, review = screen.load(args.test_review)
        pinned = evidence['batchReports']['static']
        batch_ref, batch = audit.frozen_input(pinned['path'], static.SCHEMA, 'batchResultIdentity')
        screen.require(batch_ref == pinned and prior_ref in evidence['inputs']
                       and prior['inventory'] in evidence['inputs'] and prior['policy'] == screen.POLICY
                       and all(x['observationExecuted'] is False for x in (prior, evidence)),
                       'Entry evidence and qualification lineage or scope differ')
        rows, updated = apply(prior, evidence, batch, review, confirm_source)
        refs = [prior_ref, ev_ref, rev_ref, batch_ref, *evidence['inputs']]
        d.verify_snapshots(refs)
        routes = {route: dict(Counter(row['status'] for row in rows if row['route'] == route))
                  for route in sorted({row['route'] for row in rows})}
        base = {key: value for key, value in prior.items() if key != 'qualificationIdentity'}
        result = d.seal(dict(base, candidates=rows, statusCountsByRoute=routes,
                             reasonCounts=dict(Counter(r['reason'] for r in rows)),
                             testEntryScopeEvidence={'prior': prior_ref, 'entryEvidence': ev_ref,
                                                     'review': rev_ref, 'staticBatch': batch_ref}),
                        'qualificationIdentity')
        audit.write(args.output, result)
        print(json.dumps({'newlyNotApplicable': len(updated), 'byRoute': routes,
                          'updatedTestEntries': dict(Counter(
                              r['testEntryScopeReview']['testEntry'] for r in updated.values())),
                          'observationExecuted': False}))
        print(args.output.resolve())
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'L3 test-entry scope review error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
