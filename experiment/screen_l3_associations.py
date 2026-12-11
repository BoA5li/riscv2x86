#!/usr/bin/env python3
"""Apply reviewed, artifact-bound associations to pending L3 obligations."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

import review_gmp_l3_qualification as audit

d = audit.d
POLICY = 'declared-obligation-and-bounded-association.v2'
REVIEW = 'riscv2x86.l3-association-review.v1'
MACHINE = 'riscv2x86.l3-machine-impact-evidence.v1'
KINDS = {'containment', 'call', 'data_flow', 'control_flow'}
SUBJECT_FIELDS = ('subjectIdentity', 'contextIdentity', 'occurrenceIdentity', 'fragmentId', 'route')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path, seal=None):
    ref = d.snapshot(path)
    value = d.read(ref['path'])
    if seal:
        d.checked(value, seal)
    d.verify_snapshot(ref)
    return ref, value


def index(rows, field):
    return audit.index(rows, lambda row: row[field])


def screen(prior, inventory, impact, machine, reviews):
    require(reviews['schemaVersion'] == REVIEW
            and reviews['impactEvidenceIdentity'] == impact['impactEvidenceIdentity']
            and reviews['machineImpactEvidenceIdentity'] == machine['machineImpactEvidenceIdentity'],
            'Association review uses different evidence')
    source = index(inventory['subjects'], 'subjectIdentity')
    edits = index(impact['candidates'], 'subjectIdentity')
    collected = index(machine['candidates'], 'subjectIdentity')
    groups = index(machine['functionGroups'], 'groupIdentity')
    outcomes = index(prior['candidates'], 'subjectIdentity')
    require(outcomes.keys() == source.keys(), 'Qualification and inventory subjects differ')
    reviewed = {}
    for record in index(reviews['groups'], 'groupIdentity').values():
        group = groups[record['groupIdentity']]
        ids = record['subjectIdentities']
        require(bool(ids) and len(ids) == len(set(ids))
                and set(ids) <= set(group['subjectIdentities']) and not set(ids) & reviewed.keys(),
                'Unbound, empty or repeated association review group')
        relation = record['relations']
        require(isinstance(relation, list) and bool(relation), 'Expected reviewed association types')
        for association in index(relation, 'kind').values():
            require(set(association) == {'kind', 'basis'} and association['kind'] in KINDS
                    and isinstance(association['basis'], str) and association['basis'].strip(),
                    'Invalid association review rationale')
        require(isinstance(record['pathBasis'], str) and record['pathBasis'].strip()
                and isinstance(reviews['reviewer'], str) and reviews['reviewer'].strip(),
                'Missing reviewed path or reviewer')
        for sid in ids:
            old, subject, edit, built = outcomes[sid], source[sid], edits[sid], collected[sid]
            require(all(old[k] == subject.get(k) == edit[k] == built[k] for k in SUBJECT_FIELDS)
                    and group['contextIdentity'] == old['contextIdentity']
                    and group['route'] == old['route']
                    and group['enclosingFunction'] == edit['enclosingFunction']
                    and built['groupIdentity'] == group['groupIdentity']
                    and built['edit'] == edit['edit'], 'Association subjects or edit do not match')
            dimension = record['dimension']
            contract = old['reviewedDimensions'][dimension]
            require(dimension in audit.SUPPORTED
                    and old['status'] == 'applicability_inconclusive'
                    and old['reason'] == 'translation_impact_review_required'
                    and dimension in old['pendingDimensions']
                    and dimension in old['requiredDimensions'] and dimension in edit['requiredDimensions']
                    and contract == edit['contractEvidence'][dimension] and contract['decision'] == 'required'
                    and 'reviewedReachability' not in old
                    and old['reviewedTranslationImpact'].get(dimension, {}).get(
                        'decision', 'unreviewed') == 'unreviewed',
                    'Association cannot override a resolved, excluded or conflicting obligation')
            require(edit['status'] == 'exact_edit_verified_machine_impact_unassessed'
                    and built['status'] == 'paired_function_machine_evidence_collected'
                    and edit['edit']['attemptArtifactId'] in group['unitEditAttemptIds'],
                    'Missing exact edit or paired build evidence')
            refs = [*contract['evidence'], *edit['artifactEvidence'], *group['buildEvidence']]
            for side, key in (('source', 'beforeFileDigest'), ('target', 'afterFileDigest')):
                link = group['sides'][side]
                artifact = subject['evidence'][side]
                require(link['input']['digest'] == artifact['digest'] == edit['edit'][key],
                        'Built input differs from the reviewed translation')
                refs.extend([artifact, link['input'], link['object'], link['linkedArtifact']])
            d.verify_snapshots(refs)
            pending = sorted(set(old['pendingDimensions']) - {dimension})
            reviewed[sid] = dict(old, status='eligible', reason='reviewed_obligation_path_and_association',
                                 pendingDimensions=pending, reviewComplete=not pending,
                                 eligibleDimensions=sorted(set(old['eligibleDimensions']) | {dimension}),
                                 associationReview={
                                     'dimension': dimension, 'obligation': contract['obligation'],
                                     'boundary': old['boundary'], 'reviewer': reviews['reviewer'],
                                     'groupIdentity': group['groupIdentity'],
                                     'pathBasis': record['pathBasis'], 'relations': relation,
                                     'experimentAdmission': 'not_checked',
                                 })
    require(bool(reviewed), 'No reviewed associations supplied')
    return [reviewed.get(sid, row) for sid, row in outcomes.items()], reviewed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('prior-qualification', 'impact-evidence', 'machine-evidence', 'association-review', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        prior_ref, prior = audit.frozen_input(args.prior_qualification, audit.RESULT, 'qualificationIdentity')
        impact_ref, impact = load(args.impact_evidence, 'impactEvidenceIdentity')
        machine_ref, machine = audit.frozen_input(args.machine_evidence, MACHINE, 'machineImpactEvidenceIdentity')
        review_ref, reviews = load(args.association_review)
        inventory_ref, inventory = audit.frozen_input(prior['inventory']['path'], audit.INVENTORY, 'inventoryIdentity')
        require(prior['policy'] == audit.QUALIFICATION_POLICY and inventory_ref == prior['inventory']
                and impact['inventory'] == inventory_ref and impact['qualification'] == prior_ref
                and machine['impactEvidence'] == impact_ref,
                'Qualification, inventory and machine-evidence lineage differ')
        for report in (prior, impact, machine):
            require(report['observationExecuted'] is False, 'Expected qualification-only inputs')
        refs = [prior_ref, impact_ref, machine_ref, review_ref, inventory_ref, prior['review']]
        d.verify_snapshots(refs)
        candidates, selected = screen(prior, inventory, impact, machine, reviews)
        routes = {key: dict(Counter(row['status'] for row in candidates if row['route'] == key))
                  for key in sorted({row['route'] for row in candidates})}
        d.verify_snapshots(refs)
        base = {key: value for key, value in prior.items() if key != 'qualificationIdentity'}
        result = d.seal(dict(base, policy=POLICY, candidates=candidates, statusCountsByRoute=routes,
                             reasonCounts=dict(Counter(row['reason'] for row in candidates)),
                             associationEvidence={'priorQualification': prior_ref, 'impact': impact_ref,
                                                  'machine': machine_ref, 'review': review_ref},
                             newlyScreenedCount=len(selected)), 'qualificationIdentity')
        audit.write(args.output, result)
        print(json.dumps({'newlyEligible': len(selected), 'byRoute': routes,
                          'observationExecuted': False}))
        print(args.output.resolve())
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'L3 association screening error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
