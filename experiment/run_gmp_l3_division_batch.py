#!/usr/bin/env python3
"""Batch the admitted GMP secure division edit groups under the modeled L3 contract."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import secrets
import subprocess
import sys

import resolve_gmp_l3_pilot_sites as sites
import run_gmp_l3_shared_division_pilot as trace

d, audit, require, SIDES = trace.d, trace.audit, trace.require, trace.SIDES
FUNCTIONS = (trace.DIVIDE, trace.QUOTIENT)
ROUTES = ('static', 'shared')
ERRORS = (OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError)


def division_groups(plan, impact, built):
    candidates = sites.screen.index(plan['candidates'], 'subjectIdentity')
    selected = {sid for sid, row in candidates.items() if row['function'] in FUNCTIONS}
    require(len(selected) == 8, 'Expected exactly eight admitted-scope secure division subjects')
    plan_subset = dict(plan, pilotSubjects=sorted(selected))
    groups = defaultdict(list)
    for row, group in sites.select_pilots(plan_subset, impact, built):
        require(row['function'] in FUNCTIONS and row['route'] in ROUTES, 'Unexpected batch workload')
        groups[row['route'], row['function'], group['groupIdentity']].append((row, group))
    require(len(groups) == 4 and {(route, function) for route, function, _ in groups} ==
            {(route, function) for route in ROUTES for function in FUNCTIONS}, 'Incomplete route/function matrix')
    for key, rows in sorted(groups.items()):
        row, group = rows[0]
        members = {r['subjectIdentity'] for r, _ in rows}
        require(len(rows) == 2 and members == set(group['subjectIdentities'])
                and group['unitEditCount'] == 2 and all(g == group for _, g in rows),
                'Batch requires both exact edits in each compiled group')
        yield key, row, group


def group_status(comparison):
    if not comparison:
        return 'inconclusive'
    statuses = {row['status'] for row in comparison['platformComparisons'].values()}
    if 'pattern_differs' in statuses:
        return 'pattern_differs'
    return 'verified_on_observed_inputs' if statuses == {'pattern_matches'} else 'inconclusive'


def run_group(job, inputs, backend, plugin, work, timeout):
    index, (key, selected, group) = job
    route, function, group_id = key
    root = work / f'group-{index:02}'
    root.mkdir()
    row, static_builds, reused, errors = None, {}, [], {}
    reports, samples = {}, {}
    try:
        row = sites.inspect(selected, group)
        require(all(row['sides'][side]['status'] == 'byte_matched_group_sites' for side in SIDES),
                'The linked multiply sites need review')
        if route == 'static':
            static_builds, reused = trace.archived_static_builds(
                {'inputs': inputs}, row, function=function, batch_subjects=group['subjectIdentities'])
    except ERRORS as exc:
        errors['preparation'] = str(exc)
    if not errors:
        cookie = 0xBA0000000000 | secrets.randbits(40)
        for side in SIDES:
            try:
                samples[side], reports[side] = trace.run_side(
                    side, row, backend, plugin, cookie, root / side, timeout, static_builds.get(side))
            except ERRORS as exc:
                errors[side] = str(exc)
    comparison = None
    if not errors:
        try:
            comparison = trace.cache.compare(samples, line_bytes={side: 64 for side in SIDES})
        except ERRORS as exc:
            errors['comparison'] = str(exc)
    refs = [*reused, *(ref for report in reports.values()
                      for ref in [report['linkedArtifact'], *report['comparisonInputs']])]
    d.verify_snapshots(refs)
    return {'groupIdentity': group_id, 'route': route, 'function': function,
            'subjectIdentities': group['subjectIdentities'], 'unitEditCount': group['unitEditCount'],
            'status': group_status(comparison), 'siteEvidence': row, 'errors': errors,
            'comparison': comparison, 'reports': reports, 'inputRefs': refs, 'runDirectory': str(root)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('admission-plan', 'backend', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()
    try:
        require(1 <= args.jobs <= 4 and 1 <= args.timeout <= 600, 'Invalid parallelism or timeout')
        pref, plan = audit.frozen_input(args.admission_plan, sites.SCHEMA, 'admissionPlanIdentity')
        _, iref, mref = plan['inputs'][:3]
        actual_i, impact = sites.screen.load(iref['path'], 'impactEvidenceIdentity')
        actual_m, built = audit.frozen_input(mref['path'], sites.screen.MACHINE, 'machineImpactEvidenceIdentity')
        require(actual_i == iref == built['impactEvidence'] and actual_m == mref
                and plan['observationExecuted'] is False, 'Archived batch evidence lineage differs')
        groups = list(division_groups(plan, impact, built))
        bref = d.snapshot(args.backend)
        backend = trace.l3_qemu_backend.validate_backend(bref['path'])
        headers = [Path(path) for path in backend['files'] if path.endswith('/include/qemu/qemu-plugin.h')]
        require(len(headers) == 1, 'Pinned QEMU plugin header unavailable')
        root = args.output.resolve()
        root.mkdir()
        source = trace.ROOT / 'runtime/l3_qemu_function_cache_trace.c'
        harness = trace.ROOT / 'experiment/gmp_l3_shared_division_harness.c'
        plugin = root / 'function-cache-trace.so'
        require(trace.build([backend['targetCompiler'], '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                             '-fPIC', '-shared', '-I', str(headers[0].parents[1]),
                             str(source), '-o', str(plugin)], root) == (0, None), 'Observer build failed')
        inputs = [pref, iref, mref]
        refs = [*inputs, bref, *(d.snapshot(path) for path in (
            source, harness, plugin, root / 'build-log/execution.json'))]
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(lambda job: run_group(job, inputs, backend, plugin, root, args.timeout),
                                    enumerate(groups, 1)))
        trace.l3_qemu_backend.validate_backend(bref['path'])
        d.verify_snapshots([*refs, *(ref for row in results for ref in row['inputRefs'])])
        group_counts = Counter(r['status'] for r in results)
        subject_counts = Counter()
        for r in results:
            subject_counts[r['status']] += len(r['subjectIdentities'])
        summary = {'candidateCount': 8, 'groupCount': 4, 'groupStatusCounts': dict(group_counts),
                   'subjectsByGroupStatus': dict(subject_counts),
                   'groups': [{k: r[k] for k in ('route', 'function', 'status', 'errors')} for r in results]}
        report = root / 'division-l3-batch.json'
        audit.write(report, d.seal({'schemaVersion': 'riscv2x86.gmp-l3-division-batch.v1', 'inputs': refs,
            'scope': 'two_fixed_layout_inputs_ordered_modeled_guest_cache_line_pattern_per_platform',
            'attribution': 'compiled_edit_group', 'summary': summary, 'groups': results,
            'standalonePerEditProofProduced': False, 'frameworkL3ResultProduced': False},
            'divisionBatchIdentity'))
        print(json.dumps(summary))
        print(report)
        return 1 if group_counts['pattern_differs'] else 3 if group_counts['inconclusive'] else 0
    except ERRORS as exc:
        print(f'GMP division L3 batch error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
