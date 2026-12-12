#!/usr/bin/env python3
"""Screen retained L3 subjects from declared API roots and archived inputs."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import collect_l3_batch_entry_evidence as linked
import review_l3_test_entry_scope as scope

d = linked.d
require = linked.require
audit = scope.audit
SIDES = scope.SIDES


def root_paths(graph, function, roots):
    functions, direct, imports = graph
    if function not in functions:
        return {}
    possible = {owner: dict(edges) for owner, edges in direct.items()}
    for owner, edges in imports.items():
        for name, edge in edges.items():
            if name in functions:
                possible.setdefault(owner, {}).setdefault(name, dict(
                    edge, callee=name, importSymbol=edge['callee'], binding='plt_hint'))
    result = {}
    for root in roots:
        if root not in functions:
            continue
        normal = linked.walk(direct, root)
        hinted = linked.walk(possible, root)
        if function in normal:
            result[root] = {'status': 'direct_named_path', 'path': linked.path_to(normal, function)}
        elif function in hinted:
            result[root] = {'status': 'path_requires_symbol_binding',
                            'path': linked.path_to(hinted, function)}
    return result


def local_input(ref, name):
    actual, content = d.snapshot_content(ref['path'])
    require(actual == ref, 'Archived input digest differs')
    lines = content.raw.decode('utf-8', errors='replace').splitlines()
    call = re.compile(r'\b' + re.escape(name) + r'\s*\(')
    hits = []
    for i, line in enumerate(lines):
        count = len(call.findall(line))
        if count:
            end = min(len(lines), i + 9)
            hits.append({'line': i + 1, 'matches': count,
                         'text': '\n'.join(lines[i:end])[:4096]})
    d.verify_snapshot(ref)
    return {'input': ref, 'matchingLines': len(hits), 'excerpt': hits[:24]}


def scan(job, tools):
    try:
        return {'graph': linked.scan(job, tools, 90)}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {'failure': str(exc)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scope-evidence', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--root', action='append', required=True)
    parser.add_argument('--inspect-input', action='append', default=[])
    parser.add_argument('--source-objdump', default='riscv64-linux-gnu-objdump')
    parser.add_argument('--target-objdump', default='objdump')
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    try:
        require(1 <= args.jobs <= 16, 'Expected 1 to 16 workers')
        report_ref, report = audit.frozen_input(args.scope_evidence,
            'riscv2x86.l3-pending-scope-evidence.v1', 'pendingScopeEvidenceIdentity')
        kval_ref, queue_ref, ev_ref, batch_ref = report['inputs']
        actual, entries = audit.frozen_input(ev_ref['path'],
            'riscv2x86.l3-batch-entry-evidence.v1', 'batchEntryEvidenceIdentity')
        require(actual == ev_ref and report['observationExecuted'] is False, 'Entry evidence differs')
        entry_index = scope.screen.index(entries['candidates'], 'subjectIdentity')
        by_side = {}
        for side in SIDES:
            path = shutil.which(getattr(args, side + '_objdump'))
            require(path is not None, 'Missing disassembler for ' + side)
            by_side[side] = d.snapshot(path)
        jobs, inputs, groups, seen = {}, {}, [], set()
        roots = sorted(set(args.root))
        for group in report['groups']:
            function = group['function']
            records = [entry_index[key] for key in group['subjects']]
            require(records and not seen.intersection(group['subjects']), 'Repeated or empty group')
            seen.update(group['subjects'])
            for row in records:
                require(all(row[k] == group[k] for k in ('route','contextIdentity','testEntry','function'))
                        and row['sides'] == records[0]['sides']
                        and row['artifacts'] == records[0]['artifacts'], 'Group inputs differ')
            artifacts = records[0]['artifacts']
            groups.append((group, artifacts))
            for side in SIDES:
                image = group['sides'][side]['image']
                require(image == artifacts[side].get('library', artifacts[side]['program']),
                        'Scoped ELF does not match retained entry evidence')
                if group['sides'][side]['functionSymbols']['status'] == 'no_matching_function_symbol':
                    ref = artifacts[side]['input']
                    inputs[(d.identity(ref), function)] = (ref, function)
                else:
                    key = d.identity(image)
                    jobs[key] = (key, side, image)
                    if function in args.inspect_input:
                        ref = artifacts[side]['input']
                        inputs[(d.identity(ref), function)] = (ref, function)
        require(len(seen) == report['summary']['subjects'], 'Incomplete pending subjects')
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            scans = dict(zip(jobs, pool.map(lambda job: scan(job, by_side), jobs.values())))
            excerpts = dict(zip(inputs, pool.map(lambda args: local_input(*args), inputs.values())))
        rows = []
        counts = {side: Counter() for side in SIDES}
        for group, artifacts in groups:
            function = group['function']
            collected = {}
            for side in SIDES:
                image = group['sides'][side]['image']
                if group['sides'][side]['functionSymbols']['status'] == 'no_matching_function_symbol':
                    status = 'local_input_review'
                    detail = excerpts[(d.identity(artifacts[side]['input']), function)]
                else:
                    result = scans[d.identity(image)]
                    if 'failure' in result:
                        status, detail = 'disassembly_unavailable', result
                    else:
                        detail = root_paths(result['graph'], function, roots)
                        status = 'root_path_evidence' if detail else 'no_named_root_path'
                counts[side][status] += len(group['subjects'])
                collected[side] = {'image': image, 'status': status, 'evidence': detail}
                if function in args.inspect_input and status != 'local_input_review':
                    collected[side]['inputEvidence'] = excerpts[
                        (d.identity(artifacts[side]['input']), function)]
            rows.append({**{k: group[k] for k in (
                'route', 'contextIdentity', 'testEntry', 'function', 'subjects', 'nextAction')},
                'sides': collected})
        refs = [report_ref, kval_ref, queue_ref, ev_ref, batch_ref, *by_side.values()]
        d.verify_snapshots([*refs, *(job[2] for job in jobs.values()),
                            *(ref for ref, _ in inputs.values())])
        summary = {'subjects': len(seen), 'contextFunctionGroups': len(groups),
                   'imageScans': len(scans), 'localInputs': len(excerpts),
                   'sideEvidenceCounts': counts}
        audit.write(args.output, d.seal({
            'schemaVersion': 'riscv2x86.l3-pending-root-path-evidence.v1',
            'inputs': refs, 'roots': roots, 'summary': summary,
            'groups': rows, 'observationExecuted': False,
        }, 'rootPathEvidenceIdentity'))
        print(json.dumps(summary))
        print(args.output.resolve())
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'L3 pending path evidence error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
