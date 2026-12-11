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


def object_graph(objects, roots, label_fields, interfaces=()):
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
    traces, available, missing, ambiguous = named_traces(providers, definitions, undefined, roots)
    by_interface = {}
    for symbol in sorted(interfaces):
        paths, present, _, aliases = named_traces(providers, definitions, undefined, {symbol})
        by_interface[symbol] = {'traces': paths, 'present': bool(present),
                                'ambiguousSymbols': sorted(aliases)}
    return {
        'labels': labels, 'traces': traces, 'definitions': definitions,
        'localFunctions': local_functions, 'interfaces': by_interface,
        'summary': {
            'objectCount': len(labels), 'inspectedObjects': len(definitions),
            'reachableObjectCount': len(traces), 'presentRoots': sorted(available),
            'missingRoots': sorted(roots - available), 'externalSymbols': sorted(missing),
            'ambiguousSymbols': sorted(ambiguous), 'objectIssues': issues,
            'interfaceRootsPresent': sorted(key for key, value in by_interface.items() if value['present']),
            'interfaceRootsMissing': sorted(key for key, value in by_interface.items() if not value['present']),
        },
    }


def named_traces(providers, definitions, undefined, roots):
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
    return traces, available, missing, ambiguous


def trace_path(labels, traces, key):
    path = []
    while key is not None:
        via, parent = traces[key]
        path.append({'symbol': via, 'object': labels[key]})
        key = parent
    return list(reversed(path))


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
    return {'status': 'named_dependency_detected', 'functionEvidence': form,
            'path': trace_path(graph['labels'], graph['traces'], key)}


def interface_references(graph, key):
    return {
        symbol: {'path': trace_path(graph['labels'], value['traces'], key),
                 'ambiguousSymbols': value['ambiguousSymbols']}
        for symbol, value in graph['interfaces'].items() if key in value['traces']
    }


def read_reference(ref):
    actual, content = d.snapshot_content(ref['path'])
    if actual != {key: ref[key] for key in ('path', 'resolvedPath', 'digest')}:
        raise ValueError(f'Captured input changed: {ref["path"]}')
    return content.raw


def collect(inventory, qualification, roster, campaign, root_sources, roots, source_root,
            interfaces=()):
    pending, ungrouped = batch.pending_groups(inventory, qualification, source_root)
    tasks = j.index(roster['contexts'], lambda row: row['contextIdentity'])
    campaign_contexts = j.index(campaign['contexts'], lambda row: row['contextIdentity'])
    profiles = {}

    @lru_cache(maxsize=None)
    def shared_graph(side, identity):
        action = binding.capture_actions(campaign, side, {identity})[identity]
        link = d.captured_link(action)
        inputs = [(ref, read_reference(ref)) for ref in link['inputs']]
        graph = object_graph(inputs, roots, ('argumentIndex', 'digest'), interfaces)
        key = f'shared:{side}:{identity}'
        profiles[key] = {'library': link['originalOutput'], **graph['summary']}
        return key, graph

    @lru_cache(maxsize=None)
    def archive_graph(path, resolved, digest):
        ref = {'path': path, 'resolvedPath': resolved, 'digest': digest}
        members = archive_members(read_reference(ref), readonly=True)
        inputs = [({'name': item['name'], 'offset': item['headerOffset'],
                    'digest': item['digest']}, item['bytes']) for item in members]
        graph = object_graph(inputs, roots, ('offset', 'digest'), interfaces)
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
                sides = {side: dict(candidate_path(graph, key, function), profile=profile,
                                    upstreamInterfaces=interface_references(graph, key))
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


def upstream_interface_map(report, catalog):
    inverse = {symbol: [] for symbol in catalog}
    group_rows = []
    totals = Counter()
    for group in report['groups']:
        counts = Counter()
        by_instance = []
        signatures = set()
        group_key = {key: group[key] for key in ('sourceFile', 'enclosingFunction')}
        for row in group['instances']:
            source = set(row['sides'].get('source', {}).get('upstreamInterfaces', ()))
            target = set(row['sides'].get('target', {}).get('upstreamInterfaces', ()))
            if set(row['sides']) != {'source', 'target'} or any(
                    side['status'] in ('candidate_object_unchecked', 'named_dependency_universe_incomplete')
                    for side in row['sides'].values()):
                status = 'route_or_graph_gap'
            elif source != target:
                status = 'asymmetric_interface_candidates'
            elif not source:
                status = 'no_catalogued_interface_candidate'
            elif len(source) > 1:
                status = 'multiple_paired_interface_candidates'
            else:
                status = 'one_paired_interface_candidate'
            signatures.add((tuple(sorted(source)), tuple(sorted(target)), status))
            counts[status] += 1
            by_instance.append({**{key: row[key] for key in
                                  ('subjectIdentity', 'contextIdentity', 'route')},
                                'status': status, 'sourceInterfaces': sorted(source),
                                'targetInterfaces': sorted(target)})
        for symbol in sorted({key for row in by_instance
                              for side in ('sourceInterfaces', 'targetInterfaces') for key in row[side]}):
            hits = [row for row in by_instance
                    if symbol in row['sourceInterfaces'] or symbol in row['targetInterfaces']]
            inverse[symbol].append({**group_key, 'candidateCount': len(hits),
                                    'pairedCount': sum(symbol in row['sourceInterfaces']
                                                       and symbol in row['targetInterfaces']
                                                       for row in hits)})
        totals.update(counts)
        group_rows.append(dict(group_key, statusCounts=dict(counts),
                               contextDependent=len(signatures) > 1, instances=by_instance))
    return {
        'scope': 'catalogued_interface_candidates_in_captured_named_object_dependencies',
        'qualificationModified': False, 'functionLevelCallGraphProven': False,
        'summary': {'groups': len(group_rows), 'candidates': sum(totals.values()),
                    'ungrouped': len(report['ungrouped']), 'byStatus': dict(totals),
                    'groupsWithContextDifferences': sum(row['contextDependent'] for row in group_rows)},
        'interfaces': [{**catalog[symbol], 'groups': inverse[symbol]} for symbol in sorted(catalog)],
        'groups': group_rows, 'ungrouped': report['ungrouped'],
    }


def load_catalog(ref):
    value = d.strict_json(read_reference(ref))
    entries = j.index(value['interfaces'], lambda item: item['symbol'])
    if (not entries or any(not all(isinstance(item.get(key), str) and item[key].strip()
                                  for key in ('symbol', 'interface', 'contract'))
                           for item in entries.values())):
        raise ValueError('Interface catalogue needs symbols, names and contract references')
    return entries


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
    parser.add_argument('--interface-catalog', type=Path)
    parser.add_argument('--interface-map', type=Path)
    args = parser.parse_args()
    try:
        if bool(args.interface_catalog) != bool(args.interface_map):
            raise ValueError('Supply --interface-catalog and --interface-map together')
        inv_ref, inv = j.frozen_input(args.inventory, j.INVENTORY, 'inventoryIdentity')
        qual_ref, qual = j.frozen_input(args.qualification, j.RESULT, 'qualificationIdentity')
        if qual['inventory'] != inv_ref:
            raise ValueError('Qualification refers to a different inventory')
        roster_ref, roster = j.frozen_input(inv['roster']['path'], binding.PLAN, 'rosterIdentity')
        if roster_ref != inv['roster']:
            raise ValueError('Roster changed')
        campaign = d.strict_json(read_reference(roster['campaign']))
        d.checked(campaign, 'qualificationIdentity')
        catalog_ref = d.snapshot(args.interface_catalog) if args.interface_catalog else None
        interfaces = load_catalog(catalog_ref) if catalog_ref else {}
        roots = [d.snapshot(path) for path in args.contract_evidence]
        report = collect(inv, qual, roster, campaign, roots, set(args.contract_root),
                         args.source_root.resolve(strict=True), interfaces)
        d.verify_snapshots([inv_ref, qual_ref, roster_ref, roster['campaign'], *roots,
                            *([catalog_ref] if catalog_ref else [])])
        j.write(args.output, dict(report, inventory=inv_ref, qualification=qual_ref))
        if args.interface_map:
            mapping = upstream_interface_map(report, interfaces)
            j.write(args.interface_map, dict(mapping, inventory=inv_ref, qualification=qual_ref,
                                             catalog=catalog_ref, evidence=d.snapshot(args.output)))
            print(json.dumps({'upstreamInterfaceMap': mapping['summary']}))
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
