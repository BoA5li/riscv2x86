#!/usr/bin/env python3
"""Pair pending shared subjects with source-identical official test witnesses."""

import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import sys

import collect_gmp_l3_entry_binding_gaps as gaps
from riscv2x86_py.native_dependency_inventory import checked_records

d, audit, require = gaps.d, gaps.audit, gaps.require
paths, SIDES = gaps.paths, gaps.SIDES
scope = paths.scope


def pair_entries(rows, entries, subjects):
    static = defaultdict(list)
    index = scope.screen.index(entries['candidates'], 'subjectIdentity')
    for record in index.values():
        if record['route'] == 'static':
            static[record['fragmentId'], record['function']].append(record)
    for sid in sorted(subjects):
        record = index[sid]
        row = rows[sid]
        require(row['status'] == 'applicability_inconclusive' and row['route'] == record['route'] == 'shared'
                and all(row[k] == record[k] for k in paths.local.SUBJECT_KEYS), 'Shared roster differs')
        matches = [anchor for anchor in static[record['fragmentId'], record['function']]
                   if all(anchor['artifacts'][s]['input']['digest'] == record['artifacts'][s]['input']['digest']
                          for s in SIDES)
                   and rows[anchor['subjectIdentity']]['status'] == 'not_applicable']
        yield record, matches


@lru_cache(maxsize=None)
def records(ref_path):
    return checked_records(ref_path)


def captured_program(info, side, test):
    found = {}
    for ref in info['inputs']:
        path = Path(ref['path'])
        if path.suffix != '.json':
            continue
        d.verify_snapshot(ref)
        raw = d.read(path)
        if raw.get('schemaVersion') != 'riscv2x86.project-build-records.v1':
            continue
        if not any(a['actionIdentity'] == info['testActionIdentity'] for a in raw['actions']):
            continue
        for action in records(str(path))['actions']:
            if action['actionIdentity'] == info['testActionIdentity'] and action['kind'] == 'link':
                out = action['observedOutput']
                snapshot, content = d.snapshot_content(out['path'])
                require(all(snapshot[k] == out[k] for k in ('resolvedPath', 'digest'))
                        and Path(snapshot['path']).name == test, 'Captured executable differs')
                elf = d.parse(content, readonly=True)
                require(elf['machine'] == paths.machine.MACHINES[side] and elf['elfType'] in (2, 3)
                        and elf['interpreter'], 'Captured test is not a paired dynamic executable')
                found[snapshot['path']] = {'program': snapshot, 'captureRecord': ref,
                    'testActionIdentity': action['actionIdentity'], 'needed': elf['needed']}
        d.verify_snapshot(ref)
    require(len(found) == 1, 'No unique captured dynamic test entry')
    return next(iter(found.values()))


@lru_cache(maxsize=None)
def test_programs(path, test):
    ref, receipt = scope.load_test_qualification(path)
    require(scope.qualification_test_name(receipt) == test
            and receipt['source']['testSourceDigests'] == receipt['target']['testSourceDigests'],
            'Alternate entry test receipts differ')
    return ref, {side: captured_program(receipt[side], side, test) for side in SIDES}


@lru_cache(maxsize=None)
def library_soname(path, digest, machine):
    ref, content = d.snapshot_content(path)
    require(ref['digest'] == digest, 'Candidate library changed')
    elf = d.parse(content, readonly=True)
    require(elf['machine'] == machine and elf['elfType'] == 3 and elf['soname'],
            'Candidate library is not a compatible DSO')
    return elf['soname']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qualification', 'entry-binding-gaps', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        qref, qualification = audit.frozen_input(args.qualification, audit.RESULT, 'qualificationIdentity')
        gref, gap = audit.frozen_input(args.entry_binding_gaps, 'riscv2x86.gmp-l3-entry-binding-gaps.v1',
                                           'entryBindingGapsIdentity')
        expected = qualification['pairedModulusReviewEvidence']
        pref, phase314 = audit.frozen_input(expected['path'], gaps.review.PHASE314, 'remainingPathEvidenceIdentity')
        require(pref == expected == gap['inputs'][2] and gap['inputs'][0] == qref
                and gap['qualificationIdentity'] == qualification['qualificationIdentity'],
                'Alternate entry planning must use the same qualification and evidence')
        eref = phase314['inputs'][2]
        sref = phase314['inputs'][3]
        ref, entries = audit.frozen_input(eref['path'], 'riscv2x86.l3-batch-entry-evidence.v1',
                                          'batchEntryEvidenceIdentity')
        static_ref, static = audit.frozen_input(sref['path'], scope.static.SCHEMA, 'batchResultIdentity')
        require(ref == eref and static_ref == sref == entries['batchReports']['static'],
                'Original pooled reports differ')
        rows = scope.screen.index(qualification['candidates'], 'subjectIdentity')
        contexts = scope.screen.index(static['contexts'], 'contextIdentity')
        pending = {sid for sid, r in rows.items() if r['status'] == 'applicability_inconclusive'}
        seen = [sid for group in gap['groups'] for sid in group['subjects']]
        require(len(seen) == len(pending) and set(seen) == pending, 'Pending roster differs')
        groups, unmapped = {}, []
        for record, matches in pair_entries(rows, entries, pending):
            if len(matches) != 1:
                unmapped.append({'subjectIdentity': record['subjectIdentity'], 'matchingStaticAnchors': len(matches)})
                continue
            anchor = matches[0]
            key = (record['contextIdentity'], anchor['testEntry'], anchor['contextIdentity'])
            group = groups.setdefault(key, {'subjects': [], 'libraries': {s: record['artifacts'][s]['library'] for s in SIDES}})
            require(all(group['libraries'][s] == record['artifacts'][s]['library'] for s in SIDES),
                    'One context maps to inconsistent shared libraries')
            group['subjects'].append({'subjectIdentity': record['subjectIdentity'],
                                     'staticAnchor': anchor['subjectIdentity'], 'function': record['function'],
                                     'fragmentId': record['fragmentId'],
                                     'sharedInputs': {s: record['artifacts'][s]['input'] for s in SIDES},
                                     'staticInputs': {s: anchor['artifacts'][s]['input'] for s in SIDES}})
        output, by_test = [], Counter()
        live_refs = [qref, gref, pref, eref, sref]
        for (context, test, anchor_context), group in groups.items():
            static_row = contexts[anchor_context]
            require(static_row['testEntry'] == test, 'Static batch test entry differs')
            d.verify_snapshots(ref for item in group['subjects'] for name in ('sharedInputs', 'staticInputs')
                               for ref in item[name].values())
            try:
                test_ref, programs = test_programs(static_row['qualification']['path'], test)
                require(test_ref == static_row['qualification'], 'Static test receipt differs')
                for side in SIDES:
                    library = group['libraries'][side]
                    needed = library_soname(library['path'], library['digest'], paths.machine.MACHINES[side])
                    require(needed in programs[side]['needed'], 'Official entry does not need that GMP SONAME')
                    live_refs.extend([library, programs[side]['program'], programs[side]['captureRecord']])
                live_refs.append(test_ref)
                details = {'status': 'paired_dynamic_entry_available', 'testQualification': test_ref,
                           'programs': programs}
            except (KeyError, OSError, TypeError, ValueError) as exc:
                details = {'status': 'entry_artifacts_need_review', 'detail': str(exc)}
            by_test[test] += len(group['subjects'])
            output.append(dict(group, contextIdentity=context, testEntry=test, staticContextIdentity=anchor_context,
                               **details))
        d.verify_snapshots(live_refs)
        summary = {'subjects': len(pending), 'groups': len(output), 'byAlternateTestEntry': dict(by_test),
                   'artifactStatusCounts': dict(Counter(g['status'] for g in output)),
                   'unmapped': len(unmapped), 'observationExecuted': False}
        audit.write(args.output, d.seal({'schemaVersion': 'riscv2x86.gmp-l3-alternate-entry-plan.v1',
            'qualification': qref, 'sourceGapReport': gref, 'inputs': live_refs,
            'summary': summary, 'groups': output, 'unmapped': unmapped,
            'scope': 'supplementary_entry_plan_only'}, 'alternateEntryPlanIdentity'))
        print(json.dumps(summary))
        print(args.output.resolve())
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'GMP alternate entry planning error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
