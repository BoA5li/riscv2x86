#!/usr/bin/env python3
"""Replay ordinary-API scope decisions for directly bound L3 candidates."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

import screen_l3_associations as screen

d = screen.d
audit = screen.audit
REVIEW = 'riscv2x86.l3-direct-scope-review.v1'


def apply(prior, evidence, review):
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
                interface = fact['upstreamInterfaces'].get(symbol, {})
                path = interface.get('path', [])
                image = profile['library' if row['route'] == 'shared' else 'archive']
                profile_key = fact['profile']
                profile_matches = (profile_key.startswith(f'shared:{side}:') if row['route'] == 'shared'
                                   else profile_key == f"archive:{image['digest']}:{image['path']}")
                if (fact['status'] != 'no_named_dependency_detected'
                        or fact['functionEvidence'] != 'external_function_symbol'
                        or not profile_matches
                        or profile['objectIssues'] or profile['missingRoots']
                        or len(path) != 1 or path[0]['symbol'] != symbol
                        or interface.get('ambiguousSymbols') != []):
                    break
                refs.append(image)
                obj = path[0]['object']
                if row['route'] == 'shared':
                    refs.append({k: obj[k] for k in ('path', 'resolvedPath', 'digest')})
                bindings[side] = {'profile': fact['profile'], 'image': image, 'entry': path[0]}
            if len(bindings) != 2:
                continue
            d.verify_snapshots(refs)
            updated[sid] = dict(candidate, status='not_applicable',
                                reason='reviewed_direct_ordinary_interface_scope',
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
        candidates, updated = apply(prior, evidence, review)
        refs = [prior_ref, prior['inventory'], evidence_ref, map_ref, review_ref,
                *evidence['contractEvidence'], mapping['catalog']]
        d.verify_snapshots(refs)
        routes = {route: dict(Counter(r['status'] for r in candidates if r['route'] == route))
                  for route in sorted({r['route'] for r in candidates})}
        body = {k: v for k, v in prior.items() if k != 'qualificationIdentity'}
        result = d.seal(dict(body, candidates=candidates, statusCountsByRoute=routes,
                             reasonCounts=dict(Counter(row['reason'] for row in candidates)),
                             directContractEvidence={'prior': prior_ref, 'dependency': evidence_ref,
                                                     'catalogueMap': map_ref, 'review': review_ref},
                             newlyNotApplicableCount=len(updated)), 'qualificationIdentity')
        audit.write(args.output, result)
        print(json.dumps({'newlyNotApplicable': len(updated), 'byRoute': routes,
                          'updatedInterfaces': dict(Counter(row['directContractReview']['binding']['source']
                                                          ['entry']['symbol'] for row in updated.values())),
                          'observationExecuted': False}))
        print(args.output.resolve())
        return 0
    except (KeyError, ValueError, TypeError, OSError) as exc:
        print(f'L3 direct contract review error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
