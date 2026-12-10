#!/usr/bin/env python3
"""Apply the reviewed sqr_basecase cache contract to its four bound GMP instances."""

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

import review_gmp_l3_qualification as audit


CALLER = '__gmpn_sec_powm'
CALLEE = '__gmpn_sqr_basecase'
SOURCE_FILE = 'mpn/generic/sqr_basecase.c'
BOUND = 'reference_and_unique_candidate_definition_observed'
COUNTS = {'applicability_inconclusive': 302, 'eligible': 12, 'not_applicable': 27}


def review_groups(binding, prior_ref, prior, inventory):
    if (binding['scope'] != 'object_relocations_and_frozen_baseline_attribution'
            or binding['caller'] != CALLER or binding['callee'] != CALLEE
            or binding['inventory'] != prior['inventory']
            or binding['qualification'] != prior_ref):
        raise ValueError('Phase282 binding report does not refer to this baseline and function pair')
    candidates = audit.index(prior['candidates'], lambda row: row['subjectIdentity'])
    subjects = audit.index(inventory['subjects'], lambda row: row['subjectIdentity'])
    contexts = audit.index(binding['contexts'], lambda row: row['route'])
    if contexts.keys() != {'shared', 'static'}:
        raise ValueError('Expected one shared and one static binding context')
    groups, selected = [], set()
    ref_fields = ('path', 'resolvedPath', 'digest')
    for route, context in sorted(contexts.items()):
        identities = context['subjectIdentities']
        if len(identities) != 2 or len(set(identities)) != 2 or selected.intersection(identities):
            raise ValueError('Expected two distinct subjects per route')
        if any(subjects[key]['route'] != route
               or subjects[key]['contextIdentity'] != context['contextIdentity']
               or candidates[key]['status'] != 'applicability_inconclusive' for key in identities):
            raise ValueError('Binding contains a subject outside the pending route context')
        sides = context['sides']
        if sides.keys() != {'source', 'target'}:
            raise ValueError('Binding must cover both platforms')
        refs = []
        for side in sides.values():
            candidate = side['candidate']
            callers = [item for item in side['callerObjects'] if item['calleeRelocations']]
            if (side['status'] != BOUND or side['scanIssues'] or not callers
                    or side['calleeDefinitions'] != [candidate]):
                raise ValueError('Reference to the reviewed candidate definition is not established')
            if route == 'static':
                attribution = side['attributedOffsets']
                if (candidate['offset'] not in attribution['callee']
                        or not any(item['offset'] in attribution['caller'] for item in callers)):
                    raise ValueError('Caller or callee absent from static baseline attribution')
                refs.extend(side[key] for key in ('archive', 'linkMap', 'executable'))
            else:
                if side['finalDefinedFunctions'] != {'caller': True, 'callee': True}:
                    raise ValueError('Caller or callee absent from shared library')
                refs.append(side['library'])
                refs.extend({key: item[key] for key in ref_fields} for item in [candidate, *callers])
        audit.d.verify_snapshots(refs)
        selected.update(identities)
        groups.append({
            'sourceFile': SOURCE_FILE, 'enclosingFunction': CALLEE,
            'subjectIdentities': identities,
            'boundary': f'Function-level cache access behavior of the bound secure modular '
                        f'exponentiation path in the captured {route} context '
                        f'{context["contextIdentity"]}.',
            'dimensions': {'cache_model': {
                'decision': 'required',
                'basis': 'The paired baseline has text relocations from the sec_powm object '
                         'to the uniquely defined admitted sqr_basecase implementation. '
                         'The secure exponentiation cache-access requirement therefore '
                         'applies to this implementation when used by the reviewed path.',
                'obligation': 'Within each platform, preserve the secure modular '
                              'exponentiation function\'s cache access pattern across '
                              'different operand values of the same size, with arguments '
                              'at fixed positions and equal entry machine state.',
            }},
        })
    return {'reviewer': 'Phase282 GMP evidence review', 'groups': groups}, selected


def verify_delta(prior, qualification, selected):
    before = audit.index(prior['candidates'], lambda row: row['subjectIdentity'])
    after = audit.index(qualification['candidates'], lambda row: row['subjectIdentity'])
    if before.keys() != after.keys() or len(after) != 341:
        raise ValueError('Full qualification did not retain the 341 subjects')
    if any(before[key] != after[key] for key in before.keys() - selected):
        raise ValueError('Qualification changed a subject outside the four reviewed instances')
    if any(after[key]['status'] != 'eligible' or after[key]['requiredDimensions'] != ['cache_model']
           for key in selected):
        raise ValueError('A reviewed instance did not qualify for cache_model')
    counts = Counter(row['status'] for row in after.values())
    if counts != COUNTS or qualification['observationExecuted']:
        raise ValueError(f'Unexpected full qualification outcome: {dict(counts)}')
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--prior-qualification', required=True, type=Path)
    parser.add_argument('--binding', required=True, type=Path)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        inv_ref, inventory = audit.frozen_input(args.inventory, audit.INVENTORY, 'inventoryIdentity')
        prior_ref, prior = audit.frozen_input(
            args.prior_qualification, audit.RESULT, 'qualificationIdentity')
        if prior['inventory'] != inv_ref:
            raise ValueError('Phase280 qualification belongs to a different inventory')
        binding_ref, content = audit.d.snapshot_content(args.binding)
        review, selected = review_groups(audit.d.strict_json(content.raw), prior_ref, prior, inventory)
        args.output.mkdir()
        group_path = args.output / 'sqr-basecase-group-review.json'
        audit.write(group_path, review)
        audit.d.verify_snapshot(binding_ref)
        result = args.output / 'qualification-run'
        subprocess.run([
            sys.executable, str(Path(__file__).with_name('batch_l3_qualification_review.py')),
            '--inventory', str(args.inventory), '--prior-qualification', str(args.prior_qualification),
            '--source-root', str(args.source_root), '--group-review', str(group_path),
            '--additional-evidence', str(args.binding), '--output', str(result),
        ], check=True)
        path = result / 'qualification.json'
        _, value = audit.frozen_input(path, audit.RESULT, 'qualificationIdentity')
        audit.d.verify_snapshots([prior_ref, inv_ref, binding_ref])
        counts = verify_delta(prior, value, selected)
        print(json.dumps({'verifiedChangedSubjects': len(selected), 'statusCounts': dict(counts),
                          'observationExecuted': False}))
        print(path.resolve())
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f'GMP sqr_basecase qualification replay error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
