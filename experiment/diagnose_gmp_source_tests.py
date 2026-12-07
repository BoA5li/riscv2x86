#!/usr/bin/env python3
"""Recover recorded GMP source test stages and diagnose blocked test entries."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from qualify_gmp_campaign import (
    EVIDENCE_ERRORS, SCHEMA as QUALIFICATION, before, capture_side, output_key, source_capture,
)
from qualify_gmp_instances import checked_receipt

from riscv2x86_py import native_captured_deployment as deployment
from riscv2x86_py.native_dependency_inventory import checked_records
from riscv2x86_py.project_acquisition import publish_checked
from riscv2x86_py.project_build_capture import inventory
from riscv2x86_py.verification_inputs import input_boundary

SCHEMA = 'riscv2x86.gmp-source-test-diagnostics.v1'
BLOCKER = 'captured_source_test_entry_required'


def recorded_test_stages(build, output):
    capture = build['captureConfig']
    whole = inventory(capture)
    if whole['captureIdentity'] != build['captureIdentity']:
        raise ValueError('GMP_SOURCE_TEST_CAPTURE_CHANGED')
    runs = {row['runId']: row for row in whole['runRecords']}
    observed = defaultdict(int)
    for action in whole['actions']:
        run = runs.get(action['captureRunId'])
        elf = (action.get('observedOutput') or {}).get('elfHeader') or {}
        if (run and run['stage'] != build['stageSelection'] and action['kind'] == 'link'
                and action.get('observedReturnCode') == 0 and elf.get('machine') == 243
                and elf.get('type') in (2, 3)):
            observed[run['stage']] += 1
    stages, records = [], []
    for index, (stage, count) in enumerate(sorted(observed.items()), 1):
        row = {'stage': stage, 'rv64LinkActionCount': count}
        report = inventory(capture, stage=stage)
        if report['importComplete'] and not report['selectedRunFailures']:
            path = output / f'source-test-stage-{index:03}.json'
            publish_checked(path, report, checked_records)
            records.append(path)
            row['recordsPath'] = str(path)
        else:
            row['blocker'] = 'SOURCE_TEST_CAPTURE_STAGE_INCOMPLETE'
            row['unresolved'] = report['unresolved']
            row['failedRunCount'] = len(report['selectedRunFailures'])
        stages.append(row)
    return records, stages, [
        {'stage': run['stage'], 'returnCode': run['returnCode']}
        for run in runs.values() if run['stage'] != build['stageSelection']
    ]


def diagnose_libraries(ids, libraries, entries, actions, observations):
    results = {}
    for link, soname in libraries:
        key = link['action']['actionIdentity']
        if key not in ids:
            continue
        lib = link['originalOutput']
        exact = output_key(lib)
        matches = []
        for entry in observations:
            inputs = entry.get('linkInputs', [])
            exact_input = any(output_key(row) == exact for row in inputs)
            if exact_input:
                if entry.get('blocker'):
                    status = 'exact_library_input_test_evidence_rejected'
                elif not before(link['action'], actions[entry['actionIdentity']]):
                    status = 'exact_library_input_link_order_unconfirmed'
                elif any(item['action']['actionIdentity'] == entry['actionIdentity'] for item, _ in entries[exact]):
                    status = 'verified_source_test_entry'
                else:
                    raise ValueError('GMP_SOURCE_TEST_DIAGNOSTIC_ENTRY_INDEX_MISMATCH')
            elif any(row['resolvedPath'] == lib['resolvedPath'] for row in inputs):
                status = 'library_input_digest_differs'
            elif soname in entry['needed']:
                status = 'soname_dependency_without_exact_library_input'
            else:
                continue
            matches.append({'entryActionIdentity': entry['actionIdentity'], 'path': entry['path'],
                            'status': status, 'blocker': entry.get('blocker')})
        results[key] = {'libraryActionIdentity': key, 'library': lib, 'soname': soname,
                        'entryMatchStatusCounts': dict(Counter(row['status'] for row in matches)),
                        'entries': matches}
    return results


def acquire(args):
    previous = checked_receipt(args.qualification, identity_key='qualificationIdentity', schema=QUALIFICATION)
    library_path = source_capture(args.discovery_dir)
    build = checked_records(library_path)
    selected = defaultdict(list)
    for row in previous['occurrences']:
        if row['status'] == BLOCKER:
            selected[row['contextIdentity']].append(row['occurrenceIdentity'])
    previous_contexts = {row['contextIdentity']: row for row in previous['contexts']}
    links = {ctx: [route['libraryActionIdentity'] for route in previous_contexts[ctx]['sourceRoutes']]
             for ctx in selected}
    args.output.mkdir()
    recovered, stages, runs = recorded_test_stages(build, args.output)
    test_paths = [Path(row['path']) for row in previous['captureReferences']['source']
                  if Path(row['path']).resolve() != Path(library_path).resolve()]
    test_paths.extend(Path(row['path']) for row in previous['captureProblems']['source']
                      if 'path' in row and Path(row['path']).resolve() != Path(library_path).resolve())
    observations = []
    with input_boundary():
        actions, _, libraries, entries, _, problems = capture_side(
            [Path(library_path)], [*test_paths, *recovered, *args.source_test_records], 243,
            entry_diagnostics=observations)
        lookup = diagnose_libraries({key for ids in links.values() for key in ids},
                                    libraries, entries, actions, observations)
        contexts = []
        for ctx, occurrences in selected.items():
            routes = [lookup[key] for key in links[ctx] if key in lookup]
            status = ('source_test_entry_verified' if any(
                route['entryMatchStatusCounts'].get('verified_source_test_entry') for route in routes)
                else 'source_library_capture_unavailable' if len(routes) != len(links[ctx])
                else 'no_rv64_test_link_replayed' if not observations
                else 'exact_source_test_entry_unconfirmed')
            contexts.append({'contextIdentity': ctx, 'occurrenceCount': len(occurrences),
                             'status': status, 'libraryActionIdentities': links[ctx]})
    occurrence_counts = Counter()
    for row in contexts:
        occurrence_counts[row['status']] += row['occurrenceCount']
    return deployment.seal({
        'schemaVersion': SCHEMA, 'qualificationIdentity': previous['qualificationIdentity'],
        'sourceBuildRecords': str(library_path), 'captureConfig': build['captureConfig'],
        'otherCaptureRuns': runs, 'recoveredStages': stages,
        'rv64TestLinkCount': len(observations), 'captureProblems': problems,
        'contextStatusCounts': dict(Counter(row['status'] for row in contexts)),
        'occurrenceStatusCounts': dict(occurrence_counts),
        'contexts': contexts, 'libraries': list(lookup.values()),
        'testLinks': [{k: v for k, v in row.items() if k != 'linkInputs'} for row in observations],
        'semanticApproval': False,
    }, 'diagnosticsIdentity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('discovery-dir', 'qualification', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--source-test-records', type=Path, action='append', default=[])
    args = parser.parse_args()
    try:
        report = acquire(args)
        output = args.output / 'diagnostics.json'
        publish_checked(output, report, lambda path: checked_receipt(
            path, identity_key='diagnosticsIdentity', schema=SCHEMA))
        print(json.dumps({key: report[key] for key in ('rv64TestLinkCount', 'contextStatusCounts',
                         'occurrenceStatusCounts', 'recoveredStages')}, ensure_ascii=False))
        print(output)
        return 0
    except EVIDENCE_ERRORS as exc:
        print(f'GMP source test diagnostics error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
