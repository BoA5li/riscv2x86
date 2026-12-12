#!/usr/bin/env python3
"""Bind selected GMP L3 subjects to frozen edits and prerequisite receipts."""

import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import sys

import collect_l3_machine_impact as machine
import screen_l3_associations as screen

d, audit, require = screen.d, screen.audit, screen.require
SIDES = machine.SIDES
LEVELS = ('L0', 'L1', 'L2')
BOUNDARIES = {
    '__gmpn_sec_pi1_div_qr': 'secure_division_quotient_and_remainder',
    '__gmpn_sec_pi1_div_r': 'secure_division_remainder',
    '__gmpn_sqr_basecase': 'secure_modular_exponentiation_including_square_callee',
}
CAPTURE_GAPS = (
    'function_or_path_capture_provider_unbound',
    'executed_edit_attribution_unchecked',
    'paired_input_and_object_layout_unbound',
)


def selection(qual, impact, built):
    edits = screen.index(impact['candidates'], 'subjectIdentity')
    observations = screen.index(built['candidates'], 'subjectIdentity')
    groups = screen.index(built['functionGroups'], 'groupIdentity')
    selected = []
    for row in qual['candidates']:
        if row['status'] != 'eligible':
            continue
        sid = row['subjectIdentity']
        edit, binary = edits[sid], observations[sid]
        group = groups[binary['groupIdentity']]
        review = row['associationReview']
        require(all(row[k] == edit[k] == binary[k] for k in screen.SUBJECT_FIELDS)
                and row['eligibleDimensions'] == ['cache_model']
                and review['dimension'] == 'cache_model'
                and review['groupIdentity'] == group['groupIdentity']
                and row['reason'] == 'reviewed_obligation_path_and_association'
                and sid in group['subjectIdentities']
                and edit['enclosingFunction'] == group['enclosingFunction']
                and edit['edit'] == binary['edit']
                and edit['edit']['bindingComplete'] is True
                and edit['edit']['attemptArtifactId'] in group['unitEditAttemptIds']
                and binary['status'] == 'paired_function_machine_evidence_collected',
                'Qualification and archived machine/edit evidence differ')
        for side, field in zip(SIDES, ('beforeFileDigest', 'afterFileDigest')):
            require(group['sides'][side]['input']['digest'] == edit['edit'][field],
                    'Archived input digest differs from exact edit')
        selected.append((row, edit, group))
    require(len(selected) == len({r['subjectIdentity'] for r, _, _ in selected}) == 12,
            'Expected the audited twelve-subject GMP scope')
    return selected


@lru_cache(maxsize=None)
def static_l1_replay(spec_path, spec_digest, source_ref, target_ref, receipt_key):
    spec_ref = d.snapshot(spec_path)
    require(spec_ref['digest'] == spec_digest, 'Static L1 specification changed')
    spec = machine.read_ref(spec_ref)
    artifacts = [
        machine.static.ProgramArtifact(side, path, 'executable', digest)
        for side, (path, digest) in zip(SIDES, (source_ref, target_ref))
    ]
    root = Path(spec_path).parent / 'observations'
    retained = d.snapshot(root / 'observations.json')
    run = machine.project.rederive_observations(spec, *artifacts, root)
    require(run == machine.read_ref(retained), 'Replayed static L1 observations differ')
    result = machine.static.finite.assess(spec, run)
    require(d.identity(result) == receipt_key and result['status'] == 'verified',
            'Replayed static L1 comparison differs')
    return retained


def static_l1_admission(layer, builds):
    if layer['status'] != 'verified' or layer.get('evidenceIdentity'):
        return layer, []
    spec_ref = layer['executionSpec']
    logs = layer['observationFiles']
    d.verify_snapshots([spec_ref, *logs])
    comparison = layer['comparison']
    comparison_key = d.identity(comparison)
    retained = static_l1_replay(spec_ref['path'], spec_ref['digest'], *(
        (builds[s]['executable']['path'], builds[s]['executable']['digest']) for s in SIDES
    ), comparison_key)
    require(retained in logs, 'Static L1 observation is not part of the archived receipt')
    d.verify_snapshots([spec_ref, *logs])
    identity = d.identity({'receiptKind': 'replayed_static_finite_l1_for_cache_admission',
                           'executionSpec': spec_ref, 'observation': retained,
                           'observationFiles': logs, 'comparisonIdentity': comparison_key,
                           'executables': {s: builds[s]['executable'] for s in SIDES}})
    return {**layer, 'evidenceIdentity': identity, 'receiptKind': 'replayed_static_finite_l1_for_cache_admission'}, [
        spec_ref, *logs]


def instance_layers(row, edit, group, contexts):
    context = contexts[row['route']][row['contextIdentity']]
    if row['route'] == 'static':
        report = context
        refs = []
        for side in SIDES:
            build = context['builds'][side]
            require(build['executable'] == group['sides'][side]['linkedArtifact']
                    and build['input'] == group['sides'][side]['input'], 'Static executable or input differs')
    else:
        checkpoint = machine.read_ref(context['checkpoint'])
        machine.checked(checkpoint, 'batchContextIdentity')
        require(checkpoint['contextIdentity'] == row['contextIdentity'] and checkpoint['failure'] is None,
                'Shared checkpoint differs')
        ref = checkpoint['formal']
        report = machine.read_ref(ref)
        machine.checked(report, 'sharedResultIdentity')
        refs = [context['checkpoint'], ref]
    machine.same_instance(report['instances'], row)
    item = next(x for x in report['instances'] if all(x.get(k) == row[k] for k in machine.KEYS))
    if row['route'] == 'static':
        layers = {k: item[k] for k in LEVELS}
        if layers['L0']['status'] == 'verified':
            require(layers['L0']['evidenceIdentity'] == d.identity(context['builds']), 'Static L0 build receipt differs')
        layers['L1'], l1_refs = static_l1_admission(layers['L1'], context['builds'])
        refs.extend(l1_refs)
    else:
        matches = [a for a in item['formalAttempts'] if a['attemptArtifactId'] == edit['edit']['attemptArtifactId']]
        require(len(matches) == 1, 'Exact shared attempt not present in the captured report')
        layers = {r['level']: r for r in matches[0]['layers'] if r['level'] in LEVELS}
    return {k: {name: layers.get(k, {}).get(name) for name in ('status', 'evidenceIdentity', 'receiptKind')}
            for k in LEVELS}, refs


@lru_cache(maxsize=None)
def linked_symbols(path, expected_digest, side):
    ref, content = d.snapshot_content(path)
    require(ref['digest'] == expected_digest, 'Linked image changed before boundary screening')
    elf = d.parse(content, readonly=True)
    require(elf['machine'] == machine.MACHINES[side] and elf['elfType'] in (2, 3),
            'Unexpected linked image for cache admission')
    symbols = defaultdict(set)
    for row in elf['staticSymbols'] + elf['dynamicSymbols']:
        if row['defined'] and row['type'] == 2 and row['size'] > 0:
            symbols[row['name']].add((row['value'], row['value'] + row['size']))
    return elf['elfType'], symbols


def boundary_locations(group, side):
    ref = group['sides'][side]['linkedArtifact']
    elf_type, symbols = linked_symbols(ref['path'], ref['digest'], side)
    function = group['enclosingFunction']
    boundary = '__gmpn_sec_powm' if function == '__gmpn_sqr_basecase' else function
    return {'elfType': elf_type, 'loadAddressBindingRequired': elf_type == 3,
            'observationBoundary': boundary, 'translatedFunction': function,
            'linkedRanges': {name: sorted(symbols.get(name, ())) for name in dict.fromkeys([boundary, function])}}


def write_plan(qual, impact, built, contexts, refs):
    results, preserved, accepted = [], list(refs), defaultdict(list)
    for row, edit, group in selection(qual, impact, built):
        layers, used = instance_layers(row, edit, group, contexts)
        contract = edit['contractEvidence']['cache_model']
        require(contract['decision'] == 'required' and contract['obligation'] == row['associationReview']['obligation'],
                'Cache obligation differs from audited scope')
        preserved.extend([*used, *edit['artifactEvidence'], *group['buildEvidence'], *contract['evidence']])
        side_evidence = {side: {name: group['sides'][side][name] for name in ('input', 'object', 'linkedArtifact')}
                         for side in SIDES}
        preserved.extend(ref for side in side_evidence.values() for ref in side.values())
        gaps = [k + '_receipt_not_verified' for k, value in layers.items()
                if value['status'] != 'verified' or not value['evidenceIdentity']]
        locations = {side: boundary_locations(group, side) for side in SIDES}
        locator_gaps = [side + '_linked_boundary_range_unresolved' for side, value in locations.items()
                        if any(len(ranges) != 1 for ranges in value['linkedRanges'].values())]
        result = {**{k: row[k] for k in screen.SUBJECT_FIELDS},
                  'attemptArtifactId': edit['edit']['attemptArtifactId'],
                  'function': group['enclosingFunction'], 'boundaryKind': BOUNDARIES[group['enclosingFunction']],
                  'obligation': contract['obligation'], 'attributionScope': group['attributionScope'],
                  'unitEditCount': group['unitEditCount'], 'prerequisiteLayers': layers,
                  'builds': side_evidence, 'linkedBoundaryLocations': locations, 'entryReadiness': 'blocked',
                  'reasonCodes': [*gaps, *locator_gaps, *CAPTURE_GAPS], 'observationExecuted': False}
        results.append(result)
        if not gaps and not locator_gaps:
            accepted[group['enclosingFunction'], row['fragmentId']].append(result)
    pilots = []
    for _, family in sorted(accepted.items(), key=lambda x: (x[0][0] != '__gmpn_sec_pi1_div_r', x[0])):
        if {r['route'] for r in family} == {'shared', 'static'} and family[0]['function'] != '__gmpn_sqr_basecase':
            pilots.extend(next(r['subjectIdentity'] for r in family if r['route'] == route) for route in ('static', 'shared'))
            break
    square = next((r['subjectIdentity'] for family in accepted.values()
                   for r in family if r['function'] == '__gmpn_sqr_basecase'), None)
    if square:
        pilots.append(square)
    unique = {}
    for ref in preserved:
        require(unique.setdefault(ref['path'], ref) == ref, 'Conflicting retained artifact refs')
    d.verify_snapshots(unique.values())
    verified_by_route = Counter(row['route'] for row in results if all(
        r['status'] == 'verified' and r['evidenceIdentity'] for r in row['prerequisiteLayers'].values()))
    return d.seal({'schemaVersion': 'riscv2x86.gmp-l3-cache-admission-plan.v1', 'inputs': list(unique.values()),
                   'candidates': results, 'pilotSubjects': pilots,
                   'candidateCount': len(results), 'byRoute': dict(Counter(r['route'] for r in results)),
                   'prerequisitesVerifiedCount': sum(verified_by_route.values()),
                   'prerequisitesVerifiedByRoute': dict(verified_by_route),
                   'linkedBoundaryResolvedCount': sum(not any(
                       reason.endswith('_linked_boundary_range_unresolved') for reason in row['reasonCodes'])
                       for row in results),
                   'admittedForFormalObservation': 0, 'observationExecuted': False},
                  'admissionPlanIdentity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qualification', 'impact-evidence', 'machine-evidence', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        qref, qual = audit.frozen_input(args.qualification, audit.RESULT, 'qualificationIdentity')
        iref, impact = screen.load(args.impact_evidence, 'impactEvidenceIdentity')
        bref, built = audit.frozen_input(args.machine_evidence, screen.MACHINE, 'machineImpactEvidenceIdentity')
        require(qual['policy'] == screen.POLICY and qual['associationEvidence']['machine'] == bref
                and qual['associationEvidence']['impact'] == built['impactEvidence'] == iref
                and all(r['observationExecuted'] is False for r in (qual, impact, built)),
                'Audited qualification and machine evidence are from different runs')
        contexts, refs = {}, [qref, iref, bref]
        for route, schema in (('shared', machine.shared.SCHEMA), ('static', machine.static.SCHEMA)):
            ref = built['batches'][route]
            actual, batch = audit.frozen_input(ref['path'], schema, 'batchResultIdentity')
            require(ref == actual, 'Batch prerequisite receipt changed')
            contexts[route] = screen.index(batch['contexts'], 'contextIdentity')
            refs.append(ref)
        plan = write_plan(qual, impact, built, contexts, refs)
        audit.write(args.output, plan)
        print(json.dumps({k: plan[k] for k in ('candidateCount', 'byRoute', 'pilotSubjects',
            'prerequisitesVerifiedCount', 'prerequisitesVerifiedByRoute', 'linkedBoundaryResolvedCount', 'admittedForFormalObservation',
            'observationExecuted')}))
        print(args.output.resolve())
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'GMP L3 cache admission error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
