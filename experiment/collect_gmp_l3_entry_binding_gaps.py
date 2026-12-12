#!/usr/bin/env python3
"""Trace all retained shared-test entry imports and identify exact binding gaps."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys

import replay_gmp_l3_paired_modulus as review

paths = review.paths
d, audit, require = review.d, review.audit, review.require
SIDES = review.SIDES
CALLERS = 'riscv2x86.l3-remaining-caller-evidence.v1'


def trace_entry(graphs, receipts, symbols):
    possible = {(role, 'library', name)
                for role, (_, _, imports) in graphs.items()
                for successors in imports.values() for name in successors}
    captured = paths.graph_path_parents(paths.bound_graph(graphs, receipts), ('program', 'main'))
    hinted = paths.graph_path_parents(paths.bound_graph(graphs, possible), ('program', 'main'))
    out = {}
    for symbol in symbols:
        node = ('library', symbol)
        if node in captured:
            out[symbol] = {'status': 'binding_supported_named_route', 'path': paths.path(captured, node)}
        elif node in hinted:
            route = paths.path(hinted, node)
            missing = sorted({(e['importer'], e['provider'], e['callee'].removesuffix('@plt'))
                              for e in route if e.get('binding') == 'recorded_symbol_provider'
                              and (e['importer'], e['provider'], e['callee'].removesuffix('@plt')) not in receipts})
            # The permissive graph supplies possible edges only. Re-label them in the persisted evidence.
            route = [dict(e, binding='unconfirmed_provider')
                     if e.get('binding') == 'recorded_symbol_provider'
                     and (e['importer'], e['provider'], e['callee'].removesuffix('@plt')) in missing
                     else e for e in route]
            out[symbol] = {'status': 'named_route_missing_provider_binding', 'path': route,
                           'missingBindings': missing}
        else:
            out[symbol] = {'status': 'no_named_route_from_main'}
    return out


def collect(job, tools):
    old_context, groups = job
    sides = {}
    for side in SIDES:
        old = old_context['sides'][side]
        artifacts = old['artifacts']
        exec_ref, stderr_ref = old['bindingProbe']['records']
        execution = paths.machine.read_ref(exec_ref)
        log_ref, log = d.snapshot_content(stderr_ref['path'])
        require(log_ref == stderr_ref and execution['failureReason'] is None
                and execution['returnCode'] == old['bindingProbe']['returnCode']
                and old['bindingProbe']['status'] == 'binding_records_collected',
                'Archived binding evidence differs')
        receipts = paths.binds(log.raw.decode('utf-8', errors='replace'), artifacts, execution['directory'])
        require(len(receipts) == old['bindingProbe']['bindingCount'], 'Cannot recover the same recorded bindings')
        graphs = {role: paths.linked.scan((d.identity(artifacts[role]), side, artifacts[role]), tools, 90)
                  for role in ('program', 'library')}
        symbols = {g['sides'][side]['searchedSymbol'] for g in groups}
        facts = trace_entry(graphs, receipts, symbols)
        d.verify_snapshots([*artifacts.values(), exec_ref, stderr_ref])
        sides[side] = {'artifacts': artifacts, 'bindingRecords': [exec_ref, stderr_ref], 'symbols': facts}
    return sides


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qualification', 'caller-evidence', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    try:
        require(1 <= args.jobs <= 16, 'Invalid worker count')
        qref, qual = audit.frozen_input(args.qualification, audit.RESULT, 'qualificationIdentity')
        cref, callers = audit.frozen_input(args.caller_evidence, CALLERS, 'remainingCallerEvidenceIdentity')
        expected = qual['pairedModulusReviewEvidence']
        pref, phase314 = audit.frozen_input(expected['path'], review.PHASE314, 'remainingPathEvidenceIdentity')
        require(pref == expected == callers['inputs'][1]
                and callers['qualificationIdentity'] == qual['qualificationIdentity']
                and all(x['observationExecuted'] is False for x in (phase314, qual)),
                'Caller evidence and qualification lineage differ')
        tools = dict(zip(SIDES, callers['inputs'][2:], strict=True))
        original = review.scope.screen.index(qual['candidates'], 'subjectIdentity')
        contexts = review.scope.screen.index(phase314['contexts'], 'contextIdentity')
        pending = {sid for sid, row in original.items() if row['status'] == 'applicability_inconclusive'}
        grouped, seen = {}, set()
        for group in callers['groups']:
            cid = group['contextIdentity']
            old = contexts[cid]
            require(group['route'] == old['route'] == 'shared', 'Unexpected test route')
            for sid in group['subjects']:
                require(sid in pending and sid not in seen and sid in old['subjects']
                        and original[sid]['contextIdentity'] == cid, 'Invalid pending caller subject')
                seen.add(sid)
                for side in SIDES:
                    data = old['sides'][side]
                    facts = data['subjects'][sid]
                    witness = group['sides'][side]
                    require(group['function'] == facts['function']
                            and witness['searchedSymbol'] == facts['searchedSymbol']
                            and witness['image'] == data['artifacts']['library'],
                            'Caller evidence does not match frozen image or symbol')
            grouped.setdefault(cid, []).append(group)
        require(seen == pending, 'Incomplete pending subject roster')
        refs = [qref, cref, pref, *tools.values()]
        d.verify_snapshots(refs)

        def run(item):
            cid, groups = item
            try:
                return collect((contexts[cid], groups), tools), None
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
                return None, str(exc)

        results, counts = [], Counter()
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for (cid, groups), (sides, failure) in zip(grouped.items(), pool.map(run, grouped.items())):
                for group in groups:
                    facts = {side: sides[side]['symbols'][group['sides'][side]['searchedSymbol']]
                             for side in SIDES} if sides else {}
                    statuses = '/'.join(facts[side]['status'] for side in SIDES) if sides else 'context_failed'
                    counts[statuses] += len(group['subjects'])
                    results.append({**{k: group[k] for k in ('contextIdentity', 'function', 'subjects')},
                                    'routes': facts, 'failure': failure})
        d.verify_snapshots(refs)
        summary = {'subjects': len(seen), 'contexts': len(grouped), 'groups': len(results),
                   'pairedRouteStatusCounts': dict(counts), 'observationExecuted': False}
        audit.write(args.output, d.seal({
            'schemaVersion': 'riscv2x86.gmp-l3-entry-binding-gaps.v1',
            'qualificationIdentity': qual['qualificationIdentity'], 'inputs': refs,
            'summary': summary, 'groups': results,
        }, 'entryBindingGapsIdentity'))
        print(json.dumps(summary))
        print(args.output.resolve())
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f'GMP test-entry binding audit error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
