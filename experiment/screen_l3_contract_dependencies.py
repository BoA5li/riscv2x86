#!/usr/bin/env python3
"""Screen all pending instances against configurable contract roots in captured builds."""

import argparse
from collections import Counter, defaultdict, deque
from functools import lru_cache
import json
from pathlib import Path
import sys

import batch_l3_qualification_review as batch
import collect_l3_route_binding as binding
from qualify_gmp_static import SCHEMA as STATIC, VERIFIED, unique
from riscv2x86_py.native_dependency_evidence import archive_members, elf_symbols

d = batch.audit.d
j = batch.audit


def object_graph(objects, roots, label_fields):
    """Follow all possible providers of named references, including weak ones."""
    providers = defaultdict(set)
    definitions, local_functions, undefined, labels = {}, {}, {}, {}
    issues = []
    for label, raw in objects:
        identity = tuple(label[key] for key in label_fields)
        if identity in labels:
            raise ValueError('Duplicate object identity in dependency universe')
        labels[identity] = label
        try:
            elf = elf_symbols(raw, include_local_functions=True)
        except (ValueError, UnicodeError) as exc:
            issues.append({'object': label, 'reason': str(exc)})
            continue
        definitions[identity] = {symbol['name'] for symbol in elf['definitions']
                                 if symbol['type'] == 2 and symbol['binding'] != 0}
        local_functions[identity] = {symbol['name'] for symbol in elf['definitions']
                                     if symbol['type'] == 2 and symbol['binding'] == 0}
        undefined[identity] = {symbol['name'] for symbol in elf['undefined']}
        for symbol in elf['definitions']:
            if symbol['binding'] != 0:
                providers[symbol['name']].add(identity)
    traces = {}
    missing = set()
    ambiguous = set()
    available = set()
    queue = deque()
    for root in sorted(roots):
        hits = sorted(key for key in providers[root] if root in definitions[key])
        if hits:
            available.add(root)
        if len(hits) > 1:
            ambiguous.add(root)
        for key in hits:
            if key not in traces:
                traces[key] = (root, None)
                queue.append(key)
    while queue:
        current = queue.popleft()
        for symbol in sorted(undefined[current]):
            hits = sorted(providers[symbol])
            if not hits:
                missing.add(symbol)
            if len(hits) > 1:
                ambiguous.add(symbol)
            for key in hits:
                if key not in traces:
                    traces[key] = (symbol, current)
                    queue.append(key)
    return {
        'labels': labels, 'traces': traces, 'definitions': definitions,
        'localFunctions': local_functions,
        'summary': {
            'objectCount': len(labels), 'inspectedObjects': len(definitions),
            'reachableObjectCount': len(traces), 'presentRoots': sorted(available),
            'missingRoots': sorted(roots - available), 'externalSymbols': sorted(missing),
            'ambiguousSymbols': sorted(ambiguous), 'objectIssues': issues,
        },
    }


def candidate_path(graph, key, function):
    if key not in graph['definitions']:
        return {'status': 'candidate_object_unchecked'}
    form = 'source_binding_and_candidate_object_only'
    if function in graph['definitions'][key]:
        form = 'external_function_symbol'
    elif function in graph['localFunctions'][key]:
        form = 'local_function_symbol'
    if key not in graph['traces']:
        if graph['summary']['objectIssues'] or graph['summary']['missingRoots']:
            return {'status': 'named_dependency_universe_incomplete', 'functionEvidence': form}
        return {'status': 'no_named_dependency_detected', 'functionEvidence': form}
    path = []
    while key is not None:
        via, parent = graph['traces'][key]
        path.append({'symbol': via, 'object': graph['labels'][key]})
        key = parent
    return {'status': 'named_dependency_detected', 'functionEvidence': form,
            'path': list(reversed(path))}


def read_reference(ref):
    actual, content = d.snapshot_content(ref['path'])
    if actual != {key: ref[key] for key in ('path', 'resolvedPath', 'digest')}:
        raise ValueError(f'Captured input changed: {ref["path"]}')
    return content.raw


def collect(inventory, qualification, roster, campaign, root_sources, roots, source_root):
    pending, ungrouped = batch.pending_groups(inventory, qualification, source_root)
    tasks = j.index(roster['contexts'], lambda row: row['contextIdentity'])
    campaign_contexts = j.index(campaign['contexts'], lambda row: row['contextIdentity'])
    profiles = {}

    @lru_cache(maxsize=None)
    def shared_graph(side, identity):
        action = binding.capture_actions(campaign, side, {identity})[identity]
        link = d.captured_link(action)
        inputs = [(ref, read_reference(ref)) for ref in link['inputs']]
        graph = object_graph(inputs, roots, ('argumentIndex', 'digest'))
        key = f'shared:{side}:{identity}'
        profiles[key] = {'library': link['originalOutput'], **graph['summary']}
        return key, graph

    @lru_cache(maxsize=None)
    def archive_graph(path, resolved, digest):
        ref = {'path': path, 'resolvedPath': resolved, 'digest': digest}
        members = archive_members(read_reference(ref), readonly=True)
        inputs = [({'name': item['name'], 'offset': item['headerOffset'],
                    'digest': item['digest']}, item['bytes']) for item in members]
        graph = object_graph(inputs, roots, ('offset', 'digest'))
        key = f'archive:{digest}:{path}'
        profiles[key] = {'archive': ref, **graph['summary']}
        return key, graph

    @lru_cache(maxsize=None)
    def static_report(path, digest):
        ref, value = j.frozen_input(path, STATIC, 'qualificationIdentity')
        if ref['digest'] != digest:
            raise ValueError('Static qualification changed')
        return value, j.index(value['contexts'], lambda row: row['contextIdentity'])

    @lru_cache(maxsize=None)
    def context_sides(route, context):
        task = tasks[context]
        if route == 'shared':
            pair = unique(list({d.identity(item): item for item in
                                task['pairedSharedRoutes']}.values()), 'SHARED_ROUTE')
            row = campaign_contexts[context]
            result = {}
            for side in ('source', 'target'):
                action = pair[f'{side}LibraryActionIdentity']
                options = [item for item in row[f'{side}Routes'] if item['libraryActionIdentity'] == action]
                if side == 'target':
                    options = [item for item in options if item['objectArgumentIndex'] ==
                               pair['targetObjectArgumentIndex'] and item['objectProducerActionIdentity'] ==
                               pair['targetObjectProducerActionIdentity']]
                obj = unique(options, 'SHARED_OBJECT')['object']
                profile, graph = shared_graph(side, action)
                result[side] = (profile, graph, (obj['argumentIndex'], obj['digest']))
            return result
        if route != 'static':
            raise ValueError(f'Unsupported candidate route: {route}')
        instances = [row for row in task['instances'] if row['route'] == 'static']
        refs = instances[0]['qualifications']
        if not refs or any(item['qualifications'] != refs for item in instances):
            raise ValueError('Static qualification order differs')
        value, by_context = static_report(refs[0]['path'], refs[0]['digest'])
        row = by_context[context]
        if row['status'] != VERIFIED:
            raise ValueError('Static candidate membership is not qualified')
        if not {item['occurrenceIdentity'] for item in instances} <= set(row['occurrenceIdentities']):
            raise ValueError('Static qualification does not cover the frozen instances')
        result = {}
        for side in ('source', 'target'):
            archive = unique([ref for ref in value[side]['inputs']
                              if Path(ref['path']).name == 'libgmp.a'], 'STATIC_ARCHIVE')
            profile, graph = archive_graph(archive['path'], archive['resolvedPath'], archive['digest'])
            member = row[f'{side}Member']
            result[side] = (profile, graph, (member['offset'], member['digest']))
        return result

    groups = []
    counts = Counter()
    for group in pending:
        function = group['enclosingFunction']
        instances = []
        for item in group['candidates']:
            try:
                sides = {side: dict(candidate_path(graph, key, function), profile=profile)
                         for side, (profile, graph, key) in
                         context_sides(item['route'], item['contextIdentity']).items()}
            except (KeyError, ValueError, OSError, TypeError) as exc:
                sides = {'evidence': {'status': 'route_evidence_unavailable', 'reason': str(exc)}}
            statuses = {side['status'] for side in sides.values()}
            if 'named_dependency_detected' in statuses:
                disposition = 'inspect_contract_path'
            elif statuses == {'no_named_dependency_detected'}:
                disposition = 'review_function_contract_and_indirect_scope'
            else:
                disposition = 'repair_route_evidence'
            counts[disposition] += 1
            instances.append({**{key: item[key] for key in
                                ('subjectIdentity', 'contextIdentity', 'route', 'line', 'column')},
                              'disposition': disposition, 'sides': sides})
        groups.append({'sourceFile': group['sourceFile'], 'enclosingFunction': function,
                       'source': group['source'], 'sourceExcerpt': group['sourceExcerpt'],
                       'instances': instances})
    return {
        'scope': 'captured_named_object_dependencies_only',
        'closedIndirectCallGraph': False, 'qualificationModified': False,
        'contractEvidence': root_sources, 'contractRoots': sorted(roots),
        'summary': {'groups': len(groups), 'screened': sum(counts.values()),
                    'ungrouped': len(ungrouped), 'dispositions': dict(counts)},
        'profiles': profiles, 'groups': groups, 'ungrouped': ungrouped,
    }


def contract_review_queue(report):
    groups = []
    for group in report['groups']:
        pending = [row for row in group['instances']
                   if row['disposition'] == 'review_function_contract_and_indirect_scope']
        if pending:
            groups.append({
                'sourceFile': group['sourceFile'], 'enclosingFunction': group['enclosingFunction'],
                'subjectIdentities': sorted(row['subjectIdentity'] for row in pending),
                'boundary': '', 'dimensions': {},
            })
    return {'reviewer': '', 'groups': groups}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--qualification', required=True, type=Path)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--contract-root', action='append', required=True)
    parser.add_argument('--contract-evidence', action='append', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--review-queue', type=Path)
    args = parser.parse_args()
    try:
        inv_ref, inv = j.frozen_input(args.inventory, j.INVENTORY, 'inventoryIdentity')
        qual_ref, qual = j.frozen_input(args.qualification, j.RESULT, 'qualificationIdentity')
        if qual['inventory'] != inv_ref:
            raise ValueError('Qualification refers to a different inventory')
        roster_ref, roster = j.frozen_input(inv['roster']['path'], binding.PLAN, 'rosterIdentity')
        if roster_ref != inv['roster']:
            raise ValueError('Roster changed')
        campaign = d.strict_json(read_reference(roster['campaign']))
        d.checked(campaign, 'qualificationIdentity')
        roots = [d.snapshot(path) for path in args.contract_evidence]
        report = collect(inv, qual, roster, campaign, roots, set(args.contract_root),
                         args.source_root.resolve(strict=True))
        d.verify_snapshots([inv_ref, qual_ref, roster_ref, roster['campaign'], *roots])
        j.write(args.output, dict(report, inventory=inv_ref, qualification=qual_ref))
        if args.review_queue:
            queue = contract_review_queue(report)
            j.write(args.review_queue, queue)
            print(json.dumps({'contractReviewGroups': len(queue['groups']),
                              'contractReviewCandidates': sum(len(row['subjectIdentities'])
                                                               for row in queue['groups'])}))
        print(json.dumps(report['summary']))
        print(args.output.resolve())
        return 0
    except (KeyError, ValueError, OSError, TypeError) as exc:
        print(f'L3 dependency screening error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
