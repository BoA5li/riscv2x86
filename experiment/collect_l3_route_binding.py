#!/usr/bin/env python3
"""Inspect a caller/callee pair in frozen GMP shared and static baselines."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

import gmp_shared_plan
from plan_gmp_static_followup import qualification_test_name
from prepare_gmp_evaluation import PLAN, frozen_input, index
from qualify_gmp_static import SCHEMA as STATIC, VERIFIED, unique
from review_gmp_l3_qualification import INVENTORY, RESULT, write
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.native_archive_selection import member_contributions
from riscv2x86_py.native_dependency_evidence import archive_members, elf_symbols


def relocations(path, symbol, readelf, *, related_prefix=None):
    result = subprocess.run([readelf, '--wide', '--relocs', str(path)], capture_output=True,
                            text=True, check=False, timeout=30)
    if result.returncode or result.stderr.strip():
        raise ValueError(result.stderr.strip() or f'readelf exited {result.returncode}')
    matches = []
    section = ''
    for line in result.stdout.splitlines():
        if line.startswith('Relocation section '):
            section = line.strip()
        suffix = r'[\w.]*' if related_prefix else ''
        name = related_prefix or symbol
        if re.search(r'(?<![\w.])' + re.escape(name) + suffix + r'(?![\w.])', line):
            matches.append({'section': section, 'record': line.strip()})
    return matches


def inspect_objects(objects, caller, callee, readelf, *, related_prefix=None):
    callers, definitions, issues = [], [], []
    references = []
    with TemporaryDirectory(prefix='l3-object-relocations-') as temp:
        scratch = Path(temp) / 'member.o'
        for label, raw in objects:
            try:
                symbols = elf_symbols(raw)
                names = {item['name'] for item in symbols['definitions'] if item['type'] == 2}
                if callee in names:
                    definitions.append(label)
                if related_prefix and any(item['name'] == callee for item in symbols['undefined']):
                    references.append(label)
                if caller not in names:
                    continue
                scratch.write_bytes(raw)
                refs = relocations(scratch, callee, readelf)
                record = dict(label, calleeRelocations=refs)
                if related_prefix:
                    record['relatedRelocations'] = relocations(
                        scratch, callee, readelf, related_prefix=related_prefix)
                callers.append(record)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                issues.append(dict(label, reason=str(exc)))
    result = {'callerObjects': callers, 'calleeDefinitions': definitions, 'scanIssues': issues}
    if related_prefix:
        result['undefinedCalleeReferences'] = references
    return result


def observation(scan, candidate, attributed=None):
    if scan['scanIssues']:
        return 'inspection_incomplete'
    callers = [item for item in scan['callerObjects'] if item['calleeRelocations']]
    if not callers:
        return 'no_caller_relocation_observed'
    if scan['calleeDefinitions'] != [candidate]:
        return 'candidate_definition_not_unique'
    if attributed is not None:
        if candidate['offset'] not in attributed['callee']:
            return 'candidate_not_attributed_in_baseline'
        if not any(item['offset'] in attributed['caller'] for item in callers):
            return 'reference_bearing_caller_not_attributed_in_baseline'
    return 'reference_and_unique_candidate_definition_observed'


def capture_actions(campaign, side, wanted):
    actions = {}
    for ref in campaign['captureReferences'][side]:
        snapshot, content = d.snapshot_content(ref['path'])
        if snapshot != ref:
            raise ValueError('Shared link capture changed')
        for action in d.strict_json(content.raw)['actions']:
            identity = action['actionIdentity']
            if identity in wanted:
                if identity in actions and actions[identity] != action:
                    raise ValueError('Conflicting captured actions')
                actions[identity] = action
    if actions.keys() != wanted:
        raise ValueError('Shared link capture incomplete')
    return actions


def shared_binding(campaign_path, task, caller, callee, readelf, *, related_prefix=None):
    campaign = d.read(campaign_path)
    d.checked(campaign, 'qualificationIdentity')
    plan = gmp_shared_plan.derive(campaign_path, task['contextIdentity'])
    context = unique([row for row in campaign['contexts']
                      if row['contextIdentity'] == task['contextIdentity']], 'SHARED_CONTEXT')
    pair = unique(list({d.identity(item): item for item in task['pairedSharedRoutes']}.values()),
                  'SHARED_ROUTE')
    result = {}
    for side in ('source', 'target'):
        action_id = pair[f'{side}LibraryActionIdentity']
        action = capture_actions(campaign, side, {action_id})[action_id]
        link = d.captured_link(action)
        if side == 'source':
            route = unique([row for row in context['sourceRoutes']
                            if row['libraryActionIdentity'] == action_id], 'SHARED_SOURCE_OBJECT')
            candidate = route['object']
        else:
            candidate = plan['originalObject']
        if candidate not in link['inputs']:
            raise ValueError('Candidate object absent from shared link')
        objects = []
        for ref in link['inputs']:
            snap, content = d.snapshot_content(ref['path'])
            if any(ref[key] != snap[key] for key in snap):
                raise ValueError('Shared link input changed')
            objects.append((ref, content.raw))
        scan = inspect_objects(objects, caller, callee, readelf, related_prefix=related_prefix)
        final_ref, content = d.snapshot_content(link['originalOutput']['path'])
        if final_ref != link['originalOutput']:
            raise ValueError('Captured shared library changed')
        elf = d.parse(content.raw, readonly=True)
        final_names = {symbol['name'] for key in ('dynamicSymbols', 'staticSymbols')
                       for symbol in elf[key] if symbol['defined'] and symbol['type'] == 2}
        present = {role: name in final_names for role, name in
                   (('caller', caller), ('callee', callee))}
        status = observation(scan, candidate)
        if status == 'reference_and_unique_candidate_definition_observed' and not all(present.values()):
            status = 'caller_or_callee_definition_not_observed_in_shared_output'
        result[side] = dict(scan, candidate=candidate, linkActionIdentity=action_id,
                            library=link['originalOutput'], inspectedInputCount=len(objects),
                            finalDefinedFunctions=present, status=status)
    return result


def static_binding(instances, context, caller, callee, readelf, *, related_prefix=None):
    refs = instances[0]['qualifications']
    if not refs or any(row['qualifications'] != refs for row in instances):
        raise ValueError('Static candidate qualification order differs')
    ref, value = frozen_input(refs[0]['path'], STATIC, 'qualificationIdentity')
    if ref != refs[0]:
        raise ValueError('Static qualification changed')
    row = unique([item for item in value['contexts'] if item['contextIdentity'] == context],
                 'STATIC_CONTEXT')
    if (row['status'] != VERIFIED or
            not {item['occurrenceIdentity'] for item in instances} <= set(row['occurrenceIdentities'])):
        raise ValueError('Static member is not admitted for these occurrences')
    result = {}
    for side in ('source', 'target'):
        inputs = value[side]
        archive = unique([item for item in inputs['inputs']
                          if Path(item['path']).name == 'libgmp.a'], 'STATIC_ARCHIVE')
        d.verify_snapshots([archive, inputs['map'], inputs['executable']])
        raw = Path(archive['resolvedPath']).read_bytes()
        members = archive_members(raw, readonly=True)
        objects = [({'name': item['name'], 'offset': item['headerOffset'], 'digest': item['digest']},
                    item['bytes']) for item in members]
        candidate = row[f'{side}Member']
        if candidate not in [label for label, _ in objects]:
            raise ValueError('Qualified static member absent at its recorded archive offset')
        elf = d.parse(Path(inputs['executable']['resolvedPath']).read_bytes(), readonly=True)
        contributions = member_contributions(
            archive, raw, Path(inputs['map']['resolvedPath']).read_text(), inputs['directory'], elf)
        if contributions != inputs['contributions']:
            raise ValueError('Static map attribution differs from qualification')
        attributed = {'caller': set(), 'callee': set()}
        for member in contributions['observedMemberSelections']:
            names = {symbol['finalSymbol']['name'] for symbol in member['attributedDefinitions']}
            for role, name in (('caller', caller), ('callee', callee)):
                if name in names:
                    attributed[role].add(member['memberHeaderOffset'])
        scan = inspect_objects(objects, caller, callee, readelf, related_prefix=related_prefix)
        d.verify_snapshots([archive, inputs['map'], inputs['executable']])
        result[side] = dict(scan, candidate=candidate, archive=archive, linkMap=inputs['map'],
                            executable=inputs['executable'], inspectedMemberCount=len(objects),
                            attributedOffsets={k: sorted(v) for k, v in attributed.items()},
                            status=observation(scan, candidate, attributed))
    return dict(testName=qualification_test_name(value), qualification=ref, sides=result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--qualification', required=True, type=Path)
    parser.add_argument('--caller', required=True)
    parser.add_argument('--callee', required=True)
    parser.add_argument('--readelf', default='readelf')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        inv_ref, inv = frozen_input(args.inventory, INVENTORY, 'inventoryIdentity')
        qual_ref, qual = frozen_input(args.qualification, RESULT, 'qualificationIdentity')
        if qual['inventory'] != inv_ref:
            raise ValueError('Qualification and inventory differ')
        roster_ref, roster = frozen_input(inv['roster']['path'], PLAN, 'rosterIdentity')
        if roster_ref != inv['roster']:
            raise ValueError('Frozen roster changed')
        d.verify_snapshot(roster['campaign'])
        tasks = index(roster['contexts'], lambda row: row['contextIdentity'])
        candidates = index(qual['candidates'], lambda row: row['subjectIdentity'])
        selected = defaultdict(list)
        for subject in inv['subjects']:
            evidence = subject.get('evidence')
            if not evidence or candidates[subject['subjectIdentity']]['status'] != 'applicability_inconclusive':
                continue
            selected[subject['contextIdentity'], subject['route']].append(subject)
        results = []
        for (context, route), subjects in selected.items():
            refs = {item['evidence']['report']['digest'] for item in subjects}
            if len(refs) != 1:
                raise ValueError('Candidates in context disagree on translation report')
            ref = subjects[0]['evidence']['report']
            d.verify_snapshot(ref)
            bindings = {item['physicalEditBinding']['instanceBindingIdentity']
                        for item in d.read(ref['path'])['findings']
                        if item.get('physicalEditBinding')
                        and (item.get('fragment') or {}).get('enclosingFunction') == args.callee}
            matches = [row for row in subjects if row['instanceBindingIdentity'] in bindings]
            if not matches:
                continue
            task = tasks[context]
            if route == 'shared':
                evidence = {'sides': shared_binding(roster['campaign']['path'], task, args.caller,
                                                    args.callee, args.readelf)}
            else:
                admitted = [row for row in task['instances'] if row['route'] == 'static']
                evidence = static_binding(admitted, context, args.caller, args.callee, args.readelf)
            results.append(dict(evidence, contextIdentity=context, route=route,
                                subjectIdentities=[row['subjectIdentity'] for row in matches]))
        if not results:
            raise ValueError('No pending candidates found for the requested callee')
        d.verify_snapshots([inv_ref, qual_ref, roster_ref, roster['campaign']])
        write(args.output, {'scope': 'object_relocations_and_frozen_baseline_attribution',
                            'runtimeReachabilityAssessed': False, 'caller': args.caller,
                            'callee': args.callee, 'inventory': inv_ref,
                            'qualification': qual_ref, 'contexts': results})
        print(json.dumps([{'route': row['route'], 'candidates': len(row['subjectIdentities']),
                           'sides': {key: side['status'] for key, side in row['sides'].items()}}
                          for row in results]))
        print(args.output.resolve())
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'L3 route binding collection error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
