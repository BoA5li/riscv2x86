#!/usr/bin/env python3
"""Replay L3 scope decisions for directly bound APIs or verified call paths."""

import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import sys
import shutil
import subprocess

import screen_l3_associations as screen
from replay_gmp_single_interface_call_review import checked_content, disassemble, named_call_path
from riscv2x86_py.native_dependency_evidence import archive_members

d = screen.d
audit = screen.audit
REVIEW = 'riscv2x86.l3-direct-scope-review.v1'


def path_checker(tools, diagnostics=None):
    @lru_cache(maxsize=None)
    def members(path, resolved, digest):
        ref = {'path': path, 'resolvedPath': resolved, 'digest': digest}
        return {(row['headerOffset'], row['digest']): row['bytes']
                for row in archive_members(checked_content(ref), readonly=True)}

    @lru_cache(maxsize=None)
    def check(side, image_json, caller_json, callee):
        image, caller = json.loads(image_json), json.loads(caller_json)
        obj = caller['object']
        if 'offset' in obj:
            raw = members(image['path'], image['resolvedPath'], image['digest'])[
                obj['offset'], obj['digest']]
        else:
            raw = checked_content(obj)
        status = 'confirmed'
        detail = None
        try:
            path = named_call_path(disassemble(raw, tools[side]['path']), caller['symbol'], callee)
            if not path:
                status = 'no_bound_named_transfer'
        except (OSError, subprocess.SubprocessError) as exc:
            path = []
            status = 'disassembly_failed'
            detail = str(exc)
        if diagnostics is not None:
            diagnostics.append({'side': side, 'image': image, 'object': obj,
                                'caller': caller['symbol'], 'callee': callee,
                                'status': status, 'detail': detail})
        # The object-level path may name a public wrapper. Its transfer to
        # the next object can originate in a local helper in this same object.
        # The decoder attributes every edge to a concrete function range.
        return path or None

    def confirm(side, image, path):
        witnesses = []
        for caller, callee in zip(path, path[1:]):
            item = check(side, json.dumps(image, sort_keys=True),
                         json.dumps(caller, sort_keys=True), callee['symbol'])
            witnesses.append(item)
        if any(item is None for item in witnesses):
            return None
        return [edge for chain in witnesses for edge in chain]

    return confirm


def bind_paths(fact, symbol, expected, side, image, confirm, *, allow_local_tail=False):
    interfaces = fact['upstreamInterfaces']
    if expected is None:
        row = interfaces.get(symbol, {})
        path = row.get('path', [])
        if len(path) == 1 and path[0]['symbol'] == symbol and row.get('ambiguousSymbols') == []:
            return {'entry': path[0]}
        return None
    if set(interfaces) != set(expected):
        return None
    bindings = {}
    for entry, symbols in sorted(expected.items()):
        row = interfaces[entry]
        path = row['path']
        if [step['symbol'] for step in path] != symbols or row['ambiguousSymbols']:
            return None
        # A dependency path may end at a wrapper in the candidate object.
        # Prove the remaining intra-object path with the same range-attributed
        # call decoder. Object co-location by itself is never a witness.
        if allow_local_tail and path[-1]['symbol'] != symbol:
            path = [*path, {'symbol': symbol, 'object': path[-1]['object']}]
        witnesses = confirm(side, image, path)
        if witnesses is not None:
            bindings[entry] = {'path': path, 'transfers': witnesses}
    if bindings.keys() != expected.keys():
        return None
    return {'entry': path[-1], 'ordinaryPaths': bindings}


def apply(prior, evidence, review, confirm=None):
    screen.require(review['schemaVersion'] == REVIEW
                   and evidence['inventory'] == prior['inventory']
                   and review['contractRoots'] == sorted(evidence['contractRoots']),
                   'Contract review and captured scope differ')
    groups = audit.index(evidence['groups'], lambda g: (g['sourceFile'], g['enclosingFunction']))
    old = screen.index(prior['candidates'], 'subjectIdentity')
    updated = {}
    for entry in audit.index(review['interfaces'], lambda r: (r['sourceFile'], r['symbol'])).values():
        symbol = entry['symbol']
        group = groups[entry['sourceFile'], symbol]
        expected = entry.get('ordinaryPaths')
        allow_local_tail = entry.get('allowBoundLocalTail', False)
        screen.require(type(allow_local_tail) is bool and (not allow_local_tail or expected is not None),
                       'Local tail review needs explicit captured object paths')
        if expected is not None:
            screen.require(confirm is not None and isinstance(expected, dict) and expected
                           and all(isinstance(path, list) and len(path) >= (1 if allow_local_tail else 2) and path[0] == name
                                   and (path[-1] == symbol or allow_local_tail and symbol not in path)
                                   and len(path) == len(set(path))
                                   for name, path in expected.items()), 'Invalid reviewed call paths')
        reasons = entry['notRequired']
        screen.require(set(reasons) == audit.SUPPORTED and all(isinstance(v, str) and v.strip()
                       for v in reasons.values()) and all(isinstance(entry[k], str) and entry[k].strip()
                       for k in ('contract', 'boundary')) and review['reviewer'].strip(),
                       'Explicit scope decisions required for every supported dimension')
        for row in group['instances']:
            sid = row['subjectIdentity']
            candidate = old[sid]
            if (candidate['status'] != 'applicability_inconclusive'
                    or candidate['reason'] != 'intent_declaration_missing'):
                continue
            screen.require(all(candidate[k] == row[k] for k in ('route', 'contextIdentity'))
                           and candidate['fragmentId'].rsplit(':', 2)[0] == group['source']['path'],
                           'Function group does not match the frozen candidate')
            refs = [group['source']]
            bindings = {}
            for side in ('source', 'target'):
                fact = row['sides'][side]
                profile = evidence['profiles'][fact['profile']]
                image = profile['library' if row['route'] == 'shared' else 'archive']
                profile_key = fact['profile']
                profile_matches = (profile_key.startswith(f'shared:{side}:') if row['route'] == 'shared'
                                   else profile_key == f"archive:{image['digest']}:{image['path']}")
                function_evidence = {'external_function_symbol'}
                if allow_local_tail:
                    function_evidence.add('local_function_symbol')
                if (fact['status'] != 'no_named_dependency_detected'
                        or fact['functionEvidence'] not in function_evidence
                        or not profile_matches
                        or profile['objectIssues'] or profile['missingRoots']):
                    continue
                binding = bind_paths(fact, symbol, expected, side, image, confirm,
                                     allow_local_tail=allow_local_tail)
                if binding is None:
                    continue
                refs.append(image)
                if row['route'] == 'shared':
                    paths = [item['path'] for item in binding.get('ordinaryPaths', {}).values()]
                    objects = [step['object'] for path in paths for step in path]
                    objects.append(binding['entry']['object'])
                    refs.extend({k: obj[k] for k in ('path', 'resolvedPath', 'digest')} for obj in objects)
                bindings[side] = {'profile': fact['profile'], 'image': image, **binding}
            if len(bindings) != 2:
                continue
            d.verify_snapshots(refs)
            updated[sid] = dict(candidate, status='not_applicable',
                                reason=('reviewed_ordinary_call_path_scope' if expected is not None
                                        else 'reviewed_direct_ordinary_interface_scope'),
                                reviewComplete=True, pendingDimensions=[],
                                directContractReview={
                                    'reviewer': review['reviewer'], 'boundary': entry['boundary'],
                                    'contract': entry['contract'], 'notRequired': reasons,
                                    'binding': bindings, 'indirectPathsProvenAbsent': False,
                                })
    return [updated.get(key, row) for key, row in old.items()], updated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('prior-qualification', 'dependency-evidence', 'interface-map', 'contract-review', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--source-objdump', default='riscv64-linux-gnu-objdump')
    parser.add_argument('--target-objdump', default='objdump')
    args = parser.parse_args()
    try:
        prior_ref, prior = audit.frozen_input(args.prior_qualification, audit.RESULT, 'qualificationIdentity')
        evidence_ref, evidence = screen.load(args.dependency_evidence)
        map_ref, mapping = screen.load(args.interface_map)
        review_ref, review = screen.load(args.contract_review)
        screen.require(prior['policy'] == screen.POLICY and prior['observationExecuted'] is False
                       and mapping['inventory'] == prior['inventory'] and mapping['evidence'] == evidence_ref
                       and mapping['qualification'] == evidence['qualification'],
                       'Review must reuse the frozen Phase298 inventory and captured dependency evidence')
        tools = {}
        if any('ordinaryPaths' in item for item in review['interfaces']):
            for side in ('source', 'target'):
                path = shutil.which(getattr(args, side + '_objdump'))
                screen.require(path is not None, 'Missing disassembler for ' + side)
                tools[side] = d.snapshot(path)
        edge_checks = []
        candidates, updated = apply(prior, evidence, review,
                                    path_checker(tools, edge_checks) if tools else None)
        refs = [prior_ref, prior['inventory'], evidence_ref, map_ref, review_ref,
                *evidence['contractEvidence'], mapping['catalog'], *tools.values()]
        d.verify_snapshots(refs)
        routes = {route: dict(Counter(r['status'] for r in candidates if r['route'] == route))
                  for route in sorted({r['route'] for r in candidates})}
        body = {k: v for k, v in prior.items() if k != 'qualificationIdentity'}
        result = d.seal(dict(body, candidates=candidates, statusCountsByRoute=routes,
                             reasonCounts=dict(Counter(row['reason'] for row in candidates)),
                             directContractEvidence={'prior': prior_ref, 'dependency': evidence_ref,
                                                     'catalogueMap': map_ref, 'review': review_ref,
                                                     'tools': tools, 'edgeChecks': edge_checks},
                             newlyNotApplicableCount=len(updated)), 'qualificationIdentity')
        audit.write(args.output, result)
        selected_groups = {(entry['sourceFile'], entry['symbol']) for entry in review['interfaces']}
        pending_before = {row['subjectIdentity'] for row in prior['candidates']
                          if row['status'] == 'applicability_inconclusive'}
        unresolved = Counter(group['enclosingFunction'] for group in evidence['groups']
                             if (group['sourceFile'], group['enclosingFunction']) in selected_groups
                             for row in group['instances']
                             if row['subjectIdentity'] in pending_before and row['subjectIdentity'] not in updated)
        print(json.dumps({'newlyNotApplicable': len(updated), 'byRoute': routes,
                          'unresolvedReviewedInterfaces': dict(unresolved),
                          'updatedInterfaces': dict(Counter(row['directContractReview']['binding']['source']
                                                          ['entry']['symbol'] for row in updated.values())),
                          'edgeChecks': dict(Counter(row['status'] for row in edge_checks)),
                          'observationExecuted': False}))
        print(args.output.resolve())
        return 0
    except (KeyError, ValueError, TypeError, OSError) as exc:
        print(f'L3 direct contract review error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
