#!/usr/bin/env python3
"""Resolve byte-checked linked instruction sites for the GMP L3 pilot."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys

import prepare_gmp_l3_cache_admission as admission

machine, screen, audit, d = admission.machine, admission.screen, admission.audit, admission.d
require, SIDES = admission.require, admission.SIDES
SCHEMA = 'riscv2x86.gmp-l3-cache-admission-plan.v1'
INSN = re.compile(r'^\s*([0-9a-fA-F]+):[ \t]+([0-9a-fA-F]+(?: +[0-9a-fA-F]+)*)[ \t]*\t'
                  r'\s*([a-z][a-z0-9.]*)\s*(.*?)\s*$')


def multiply_sites(disassembly, side):
    names = {'mulhu'} if side == 'source' else {'mul', 'mulq'}
    output = []
    for line in disassembly.splitlines():
        match = INSN.match(line)
        if match and match[3] in names:
            output.append({'address': int(match[1], 16),
                           'encoding': ''.join(match[2].lower().split()),
                           'mnemonic': 'mulhu' if side == 'source' else 'mulq'})
    return output


def linked_disassembly(ref, tool, side, symbol, expected_range):
    actual, raw = d.snapshot_content(ref['path'])
    require(actual == ref, 'Linked artifact changed')
    elf = d.parse(raw, readonly=True)
    require(elf['machine'] == machine.MACHINES[side] and elf['elfType'] in (2, 3), 'Wrong linked ELF')
    selected = machine._select_symbol(raw, elf, symbol, None)
    start = selected['value']
    section, code = machine.executable_range(raw.raw, selected)
    end = start + len(code)
    require([start, end] == expected_range and len(code) <= 65536,
            'Linked function grew or differs from the admission range')
    d.verify_snapshot(tool)
    argv = [tool['path'], '-d', '-w', '-z', '-j', section,
            '--start-address=' + hex(start), '--stop-address=' + hex(end), ref['path']]
    result = subprocess.run(argv, check=True, capture_output=True, timeout=45, env={'LC_ALL': 'C'})
    require(len(result.stdout) <= 2 * 1024 * 1024, 'Linked disassembly exceeds the evidence budget')
    text = result.stdout.decode()
    machine.verify_instruction_bytes(text, elf['machine'], start, code)
    d.verify_snapshots([ref, tool])
    return text, argv


def paired_site_sets(archived, linked, count):
    # Compare an ordered set of byte encodings. Repeated encodings at different
    # PCs cannot identify the source edit that generated one specific site.
    return (len(archived) == len(linked) == count
            and [site['encoding'] for site in archived] == [site['encoding'] for site in linked])


def select_pilots(plan, impact, machine_report):
    candidates = screen.index(plan['candidates'], 'subjectIdentity')
    edits = screen.index(impact['candidates'], 'subjectIdentity')
    by_machine_subject = screen.index(machine_report['candidates'], 'subjectIdentity')
    groups = screen.index(machine_report['functionGroups'], 'groupIdentity')
    seen = set()
    for sid in plan['pilotSubjects']:
        row = candidates[sid]
        require(sid not in seen and all(info['status'] == 'verified' and info['evidenceIdentity']
                                     for info in row['prerequisiteLayers'].values()),
                'Pilot is repeated or lacks verified prerequisite evidence')
        seen.add(sid)
        group = groups[by_machine_subject[sid]['groupIdentity']]
        require(sid in group['subjectIdentities'] and row['function'] == group['enclosingFunction']
                and row['route'] == group['route'] and row['contextIdentity'] == group['contextIdentity']
                and row['unitEditCount'] == group['unitEditCount'],
                'Machine evidence and pilot context differ')
        registered = [edits[key] for key in group['subjectIdentities']]
        require({edit['edit']['attemptArtifactId'] for edit in registered} == set(group['unitEditAttemptIds'])
                and all(edit['edit']['bindingComplete']
                        and 'mulhu' in edit['sourceStatement'] and 'mulq' in edit['targetReplacement']
                        for edit in registered),
                'Expected the complete audited multiply-high edit group')
        yield row, group


def inspect(row, group):
    sides = {}
    for side in SIDES:
        recorded = group['sides'][side]
        require(all(row['builds'][side][key] == recorded[key] for key in ('input', 'object', 'linkedArtifact')),
                'Pilot build changed')
        location = row['linkedBoundaryLocations'][side]
        require(len(location['linkedRanges'][row['function']]) == 1, 'Pilot has no unique linked function')
        linked_range = location['linkedRanges'][row['function']][0]
        text, argv = linked_disassembly(recorded['linkedArtifact'], recorded['tool'], side,
                                      row['function'], linked_range)
        archived = multiply_sites(recorded['disassembly'], side)
        linked = multiply_sites(text, side)
        status = ('byte_matched_group_sites' if paired_site_sets(archived, linked, row['unitEditCount'])
                  else 'site_mapping_needs_review')
        sides[side] = {'status': status, 'linkedArtifact': recorded['linkedArtifact'],
                       'tool': recorded['tool'], 'observationBoundary': location['observationBoundary'],
                       'linkedRanges': location['linkedRanges'], 'loadAddressBindingRequired': location['loadAddressBindingRequired'],
                       'objectSites': archived, 'linkedSites': linked, 'linkedDisassemblyCommand': argv}
    return {'subjectIdentity': row['subjectIdentity'], 'route': row['route'], 'function': row['function'],
            'attributionScope': 'compiled_edit_group_candidate_sites',
            'editGroupSubjectIdentities': group['subjectIdentities'], 'sides': sides,
            'perEditRuntimeAttributionVerified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('admission-plan', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        pref, plan = audit.frozen_input(args.admission_plan, SCHEMA, 'admissionPlanIdentity')
        _, iref, mref = plan['inputs'][:3]
        actual_i, impact = screen.load(iref['path'], 'impactEvidenceIdentity')
        actual_m, built = audit.frozen_input(mref['path'], screen.MACHINE, 'machineImpactEvidenceIdentity')
        require(iref == actual_i == built['impactEvidence'] and mref == actual_m
                and plan['observationExecuted'] is False, 'Archived pilot evidence lineage differs')
        pilots = list(select_pilots(plan, impact, built))
        require(bool(pilots), 'No admitted prerequisite pilot was selected')
        results = [inspect(row, group) for row, group in pilots]
        refs = [pref, iref, mref, *(r for row in results for s in row['sides'].values()
                                  for r in (s['linkedArtifact'], s['tool']))]
        d.verify_snapshots(refs)
        summary = {'pilotCount': len(results), 'sideSiteStatusCounts': dict(Counter(
            s['status'] for row in results for s in row['sides'].values())),
            'pairedSiteSetCount': sum(all(s['status'] == 'byte_matched_group_sites'
                                          for s in row['sides'].values()) for row in results),
            'runtimeObservationExecuted': False}
        audit.write(args.output, d.seal({'schemaVersion': 'riscv2x86.gmp-l3-pilot-linked-sites.v1',
            'inputs': refs, 'summary': summary, 'pilots': results,
            'runtimeLoadBiasVerified': False, 'formalL3ResultProduced': False}, 'pilotLinkedSitesIdentity'))
        print(json.dumps(summary))
        print(args.output.resolve())
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print(f'GMP L3 pilot site resolution error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
