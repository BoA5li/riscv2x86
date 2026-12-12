#!/usr/bin/env python3
"""Triage pending L3 subjects using retained paired ELF and test source evidence."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import sys

import review_l3_test_entry_scope as scope

audit = scope.audit
d = scope.d
screen = scope.screen
SIDES = scope.SIDES


def scan_image(job):
    side, image = job
    ref, content = d.snapshot_content(image['path'])
    screen.require(ref == image, 'Linked image digest differs')
    elf = d.parse(content, readonly=True)
    screen.require(elf['machine'] == {'source': 243, 'target': 62}[side]
                   and elf['elfType'] in (2, 3), 'Unexpected linked ELF')
    table = defaultdict(set)
    for symbol in elf['staticSymbols'] + elf['dynamicSymbols']:
        if symbol['defined'] and symbol['type'] in (2, 10):
            table[symbol['name']].add((symbol['value'], symbol['size']))
    d.verify_snapshot(ref)
    return table


def symbol_evidence(table, function):
    exact = table.get(function, set())
    variants = {name for name in table if name.startswith(function + '.')}
    aliases = {name for name, ranges in table.items()
               if name != function and any(size > 0 and (addr, size) in exact for addr, size in ranges)}
    status = ('unique_sized_function' if len(exact) == 1 and next(iter(exact))[1] > 0
              else 'exact_symbol_needs_range_review' if exact
              else 'compiler_variant_name_observed' if variants else 'no_matching_function_symbol')
    return {'status': status, 'exactRanges': sorted(exact),
            'variantNames': sorted(variants), 'sameRangeNames': sorted(aliases)}


def test_source_evidence(context, entry, evidence, markers):
    actual, report = scope.load_test_qualification(context['qualification']['path'])
    screen.require(actual == context['qualification']
                   and scope.qualification_test_name(report) == entry, 'Static test receipt differs')
    paired = {}
    for side in SIDES:
        info = report[side]
        refs = {row['path']: row for row in info['inputs']
                if row['digest'] in info['testSourceDigests']
                and Path(row['path']).name == entry + '.c'}
        if len(refs) != 1:
            return {'status': 'entry_source_unavailable_or_ambiguous', 'side': side}
        paired[side] = next(iter(refs.values()))
    screen.require(paired['source']['digest'] == paired['target']['digest'],
                   'Paired test source differs')
    d.verify_snapshots(paired.values())
    lines = Path(paired['source']['path']).read_text(encoding='utf-8').splitlines()
    names = set(markers)
    for side in SIDES:
        for edge in evidence['sides'][side]['executablePath'] or []:
            names.add(edge['callee'].removeprefix('__gmp'))
    call = re.compile(r'\b(?:' + '|'.join(map(re.escape, sorted(names))) + r')\s*\(')
    # Excerpts are review inputs and do not by themselves establish data flow.
    hits = [i for i, line in enumerate(lines) if names and call.search(line)]
    indices = sorted({i for hit in hits for i in range(max(0, hit - 2), min(len(lines), hit + 4))})
    excerpt = {str(i + 1): lines[i] for i in indices}
    d.verify_snapshots(paired.values())
    return {'status': 'captured_test_source', 'sources': paired, 'excerpt': excerpt}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qualification', 'pending', 'entry-evidence', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--source-marker', action='append', default=[])
    args = parser.parse_args()
    try:
        screen.require(1 <= args.jobs <= 16, 'Expected 1 to 16 scan workers')
        qual_ref, qual = audit.frozen_input(args.qualification, audit.RESULT, 'qualificationIdentity')
        pending_ref, pending = audit.frozen_input(args.pending, 'riscv2x86.l3-test-entry-pending.v1',
                                                 'pendingIdentity')
        entry_ref, entry = audit.frozen_input(args.entry_evidence, 'riscv2x86.l3-batch-entry-evidence.v1',
                                             'batchEntryEvidenceIdentity')
        screen.require(pending['qualificationIdentity'] == qual['qualificationIdentity']
                       and pending['entryEvidenceIdentity'] == entry['batchEntryEvidenceIdentity']
                       and qual['testEntryScopeEvidence']['entryEvidence'] == entry_ref,
                       'Qualification, pending queue and entry evidence differ')
        pending_rows = screen.index(pending['candidates'], 'subjectIdentity')
        expected = {r['subjectIdentity']: r for r in qual['candidates']
                    if r['status'] == 'applicability_inconclusive'}
        screen.require(pending_rows.keys() == expected.keys(), 'Incomplete pending queue')
        entries = screen.index(entry['candidates'], 'subjectIdentity')
        static_ref, static = audit.frozen_input(entry['batchReports']['static']['path'],
                                              scope.static.SCHEMA, 'batchResultIdentity')
        screen.require(static_ref == entry['batchReports']['static'], 'Static batch differs')
        contexts = screen.index(static['contexts'], 'contextIdentity')
        jobs, images, groups = {}, {}, {}
        for subject, row in pending_rows.items():
            evidence = entries[subject]
            screen.require(all(row[k] == expected[subject][k] == evidence[k]
                               for k in ('subjectIdentity', 'contextIdentity', 'route', 'fragmentId'))
                           and all(row[k] == evidence[k] for k in ('testEntry', 'function'))
                           and row['sideStatuses'] == {s: evidence['sides'][s]['status'] for s in SIDES},
                           'Pending entry does not match reviewed subject')
            key = (row['route'], row['contextIdentity'], row['testEntry'], row['function'], row['nextAction'])
            group = groups.setdefault(key, {'subjects': [], 'evidence': evidence})
            screen.require(evidence['artifacts'] == group['evidence']['artifacts']
                           and evidence['sides'] == group['evidence']['sides'],
                           'Conflicting evidence within context and function')
            group['subjects'].append(subject)
            for side in SIDES:
                for role, image in evidence['artifacts'][side].items():
                    if role in ('program', 'library'):
                        screen.require(images.setdefault(image['path'], image) == image,
                                       'Conflicting linked image references')
                        jobs[(side, image['digest'])] = (side, image)
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            tables = dict(zip(jobs, pool.map(scan_image, jobs.values())))
        results = []
        counts = {side: Counter() for side in SIDES}
        for (route, context, entry_name, function, action), group in groups.items():
            ev = group['evidence']
            sides = {}
            for side in SIDES:
                artifacts = ev['artifacts'][side]
                image = artifacts.get('library', artifacts['program'])
                facts = symbol_evidence(tables[(side, image['digest'])], function)
                counts[side][facts['status']] += len(group['subjects'])
                sides[side] = {'image': image, 'functionSymbols': facts,
                               'pairedEntryFacts': ev['sides'][side]}
            row = {'route': route, 'contextIdentity': context, 'testEntry': entry_name,
                   'function': function, 'nextAction': action, 'subjects': group['subjects'],
                   'sides': sides}
            if route == 'static' and action == 'review_paired_path_scope':
                row['testSourceEvidence'] = test_source_evidence(
                    contexts[context], entry_name, ev, args.source_marker)
            results.append(row)
        d.verify_snapshots([qual_ref, pending_ref, entry_ref, static_ref, *images.values()])
        summary = {'subjects': len(pending_rows), 'contextFunctionGroups': len(groups),
                   'linkedImagesScanned': len(jobs), 'sideSymbolStatusCounts': counts}
        audit.write(args.output, d.seal({
            'schemaVersion': 'riscv2x86.l3-pending-scope-evidence.v1',
            'inputs': [qual_ref, pending_ref, entry_ref, static_ref], 'summary': summary,
            'groups': results, 'observationExecuted': False,
        }, 'pendingScopeEvidenceIdentity'))
        print(json.dumps(summary))
        print(args.output.resolve())
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'L3 pending scope evidence error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
