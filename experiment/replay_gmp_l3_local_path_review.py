#!/usr/bin/env python3
"""Replay a pinned GMP review of static test branches and local callees."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

import review_l3_test_entry_scope as scope

d = scope.d
audit = scope.audit
screen = scope.screen
SIDES = scope.SIDES
ROOT_SCHEMA = 'riscv2x86.l3-pending-root-path-evidence.v1'
ROOT_ID = 'sha256:9fd5e40585c7e3fab735617ba68cee0efc8f19ccd015284437e58a404f30ed00'
SUBJECT_KEYS = ('subjectIdentity', 'fragmentId', 'contextIdentity', 'route')
# Skip C literals when matching the braces of a preprocessed function.
C_TOKEN = re.compile(r'''"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[{}]''')


def body(text, name):
    start = re.search(r'(?m)^\s*' + re.escape(name) + r'\s*\([^;{}]*\)\s*\{', text)
    if start is None:
        return None
    return braced_content(text, start.end())


def braced_content(text, start):
    depth = 1
    for token in C_TOKEN.finditer(text, start):
        depth += (token[0] == '{') - (token[0] == '}')
        if depth == 0:
            return text[start:token.start()]
    return None


def checked_text(ref):
    actual, content = d.snapshot_content(ref['path'])
    screen.require(ref == actual, 'Reviewed input changed')
    return content.raw.decode('utf-8')


def same_build(record, context, group):
    screen.require(context['testEntry'] == record['testEntry'] == group['testEntry']
                   and context['L0']['status'] == 'verified'
                   and context['L0']['evidenceIdentity'] == d.identity(context['builds']),
                   'Recorded static build differs')
    for side in SIDES:
        build = context['builds'][side]
        artifacts = record['artifacts'][side]
        facts = group['sides'][side]
        inp = (facts.get('inputEvidence') or facts['evidence'])['input']
        screen.require(inp == artifacts['input'] == build['input']
                       and facts['image'] == artifacts['program'] == build['executable'],
                       'Archived input or linked executable differs')
        d.verify_snapshot(build['executable'])


def minvert_rule(record, captured, context):
    if not scope.reviewed_path(record, ['bit_size', '__gmpn_sizeinbase']):
        return False
    rule = {'testEntry': 't-minvert', 'testSource': 'tests/mpn/t-minvert.c',
            'requiredSourceMarkers': [], 'excludedSourceMarkers': []}
    sources = scope.confirm_source(context['qualification'], rule)
    for side in SIDES:
        test_code = checked_text(sources[side])
        size = body(checked_text(captured['sides'][side]['inputEvidence']['input']), '__gmpn_sizeinbase')
        helper = body(test_code, 'bit_size') or ''
        calls = re.findall(r'\bmpn_sizeinbase\s*\(([^()]*)\)', test_code)
        if (size is None or not calls
                or not all(call.split(',')[-1].strip() == '2' for call in calls)
                or not re.search(r'\bmpn_sizeinbase\s*\(\s*xp\s*,\s*n\s*,\s*2\s*\)', helper)):
            return False
        asm = 'mulhu' if side == 'source' else 'mulq'
        part = re.search(r'if\s*\(\(\(\(base\)\s*&\s*\(\(base\)\s*-\s*1\)\)\s*==\s*0\)\)\s*'
                         r'\{[^{}]*\}\s*else\s*\{', size)
        other_branch = braced_content(size, part.end()) if part else None
        if (other_branch is None or size.count(asm) != 1
                or not re.search(r'__asm__\s*\("[^"]*' + asm + r'\b', other_branch)):
            return False
    return True


def ordinary_anchors(original, entries):
    result = {}
    for record in entries.values():
        old = original[record['subjectIdentity']]
        review = old.get('testEntryScopeReview', {})
        if (record['route'] == 'static' and record['testEntry'] == 't-div'
                and record['function'] == '__gmpn_div_qr_2'
                and old['status'] == 'not_applicable'
                and old['reason'] == 'reviewed_paired_functional_test_scope'
                and review.get('path') == ['__gmpn_div_qr_2']
                and set(review.get('notRequired', ())) == audit.SUPPORTED
                and scope.reviewed_path(record, ['__gmpn_div_qr_2'])):
            result.setdefault(record['contextIdentity'], []).append(record)
    return result


def division_rule(group, record, anchors):
    for side in SIDES:
        artifacts = record['artifacts'][side]
        if not anchors or not all(anchor['artifacts'][side] == artifacts for anchor in anchors):
            return False
        caller = body(checked_text(artifacts['input']), '__gmpn_div_qr_2') or ''
        if not re.search(r'\b' + re.escape(group['function']) + r'\s*\(', caller):
            return False
    return True


def apply(prior, root, entry, batch):
    original = screen.index(prior['candidates'], 'subjectIdentity')
    entries = screen.index(entry['candidates'], 'subjectIdentity')
    contexts = screen.index(batch['contexts'], 'contextIdentity')
    anchors = ordinary_anchors(original, entries)
    updated, deferred = {}, Counter()
    for group in root['groups']:
        key = group['testEntry'], group['function']
        if group['route'] != 'static' or key not in {
            ('t-minvert', '__gmpn_sizeinbase'),
            ('t-div', 'mpn_div_qr_2n_pi2'), ('t-div', 'invert_4by2'),
        }:
            continue
        context = contexts[group['contextIdentity']]
        records = [entries[key] for key in group['subjects']]
        screen.require(bool(records), 'Empty reviewed group')
        for record in records:
            old = original[record['subjectIdentity']]
            screen.require(all(old[k] == record[k] for k in SUBJECT_KEYS)
                           and all(group[k] == record[k] for k in ('route', 'contextIdentity', 'testEntry', 'function'))
                           and old['status'] == 'applicability_inconclusive'
                           and old['reason'] == 'intent_declaration_missing'
                           and not old.get('requiredDimensions') and not old.get('eligibleDimensions')
                           and old['subjectIdentity'] not in updated,
                           'Review candidate differs from the pending subject')
            same_build(record, context, group)
        record = records[0]
        context_anchors = anchors.get(group['contextIdentity'], [])
        if group['testEntry'] == 't-minvert':
            proven = minvert_rule(record, group, context)
            reason = 'reviewed_translation_branch_not_taken_in_test_scope'
            basis = 'The fixed radix 2 selects the power-of-two branch in both archived units.'
            witnesses = []
        else:
            proven = division_rule(group, record, context_anchors)
            reason = 'reviewed_local_callee_of_paired_functional_test_scope'
            basis = 'The archived local helper belongs to the same bounded ordinary division call path.'
            witnesses = [anchor['subjectIdentity'] for anchor in context_anchors]
        if not proven:
            deferred[group['function']] += len(records)
            continue
        for record in records:
            sid = record['subjectIdentity']
            updated[sid] = dict(original[sid], status='not_applicable', reason=reason,
                                reviewComplete=True, pendingDimensions=[],
                                localPathScopeReview={
                                    'testEntry': group['testEntry'], 'function': group['function'],
                                    'basis': basis, 'anchorSubjects': witnesses,
                                    'boundScope': 'recorded_static_test_path_only',
                                    'artifactRefs': record['artifacts'],
                                    'rootPathEvidenceIdentity': root['rootPathEvidenceIdentity'],
                                })
    screen.require(len(updated) + sum(deferred.values()) == 11, 'Pinned review did not cover eleven subjects')
    return [updated.get(key, row) for key, row in original.items()], updated, dict(deferred)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root-path-evidence', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        root_ref, root = audit.frozen_input(args.root_path_evidence, ROOT_SCHEMA, 'rootPathEvidenceIdentity')
        screen.require(root['rootPathEvidenceIdentity'] == ROOT_ID, 'Different snapshot requires a new scope review')
        scope_ref, prior_ref, queue_ref, entry_ref, batch_ref, *_ = root['inputs']
        actual_prior, prior = audit.frozen_input(prior_ref['path'], audit.RESULT, 'qualificationIdentity')
        actual_entry, entry = audit.frozen_input(entry_ref['path'], 'riscv2x86.l3-batch-entry-evidence.v1',
                                                'batchEntryEvidenceIdentity')
        actual_batch, batch = audit.frozen_input(batch_ref['path'], scope.static.SCHEMA, 'batchResultIdentity')
        screen.require(prior_ref == actual_prior and entry_ref == actual_entry
                       and batch_ref == actual_batch == entry['batchReports']['static']
                       and prior['testEntryScopeEvidence']['entryEvidence'] == entry_ref
                       and all(row['observationExecuted'] is False for row in (prior, root, entry)),
                       'Reviewed evidence lineage differs')
        refs = [root_ref, scope_ref, prior_ref, queue_ref, entry_ref, batch_ref]
        d.verify_snapshots(refs)
        rows, updated, deferred = apply(prior, root, entry, batch)
        routes = {route: dict(Counter(row['status'] for row in rows if row['route'] == route))
                  for route in sorted({row['route'] for row in rows})}
        d.verify_snapshots(refs)
        base = {key: value for key, value in prior.items() if key != 'qualificationIdentity'}
        audit.write(args.output, d.seal(dict(
            base, candidates=rows, statusCountsByRoute=routes,
            reasonCounts=dict(Counter(r['reason'] for r in rows)),
            localPathScopeEvidence={'prior': prior_ref, 'rootPaths': root_ref},
        ), 'qualificationIdentity'))
        print(json.dumps({'newlyNotApplicable': len(updated), 'byRoute': routes,
                          'byTestEntry': dict(Counter(row['localPathScopeReview']['testEntry']
                                                      for row in updated.values())),
                          'deferredReviewedFunctions': deferred, 'observationExecuted': False}))
        print(args.output.resolve())
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'GMP L3 local path review error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
