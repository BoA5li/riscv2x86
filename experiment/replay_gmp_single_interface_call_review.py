#!/usr/bin/env python3
"""Resolve the deferred single-interface GMP instances against captured calls."""

import argparse
from collections import Counter, defaultdict, deque
from functools import lru_cache
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

import collect_l3_route_binding as route
import review_gmp_l3_qualification as audit
from riscv2x86_py.native_dependency_evidence import archive_members

d = audit.d
BOUND = 'reference_and_unique_candidate_definition_observed'
RULES = {
    '__gmpz_inp_str_nowhite': ('__gmpz_inp_str', 'I_002fO-of-Integers', 'ordinary integer stream input'),
    'pow_equals': ('__gmpn_perfect_power_p', 'Integer-Roots', 'perfect-power classification'),
    '__gmpn_mod_1s_4p_cps': ('__gmpn_mod_1', 'Low_002dlevel-Functions', 'single-limb remainder preparation'),
}


def named_call_path(disassembly, start, end):
    """Attribute transfers to the ELF function range, not the last label printed."""
    edges = defaultdict(dict)
    ranges = defaultdict(list)
    symbol = re.compile(r'^\s*([0-9a-f]+)\s+[a-zA-Z! ]*\bF\s+(\S+)\s+([0-9a-f]+)\s+(.+?)\s*$')
    for line in disassembly.splitlines():
        match = symbol.match(line)
        if match:
            address, section, size, name = match.groups()
            begin, size = int(address, 16), int(size, 16)
            if size:
                ranges[section].append((begin, begin + size, name))
    function_names = {name for rows in ranges.values() for _, _, name in rows}
    section_header = re.compile(r'^Disassembly of section (.+):$')
    label_header = re.compile(r'^\s*([0-9a-f]+) <(\.L[^>]+)>:$')
    labels = {}
    section = ''
    for line in disassembly.splitlines():
        header = section_header.match(line)
        if header:
            section = header.group(1)
        label = label_header.match(line)
        if label:
            labels[section, label.group(2)] = int(label.group(1), 16)
    instruction = re.compile(r'^\s*([0-9a-f]+):\s+(.*)')
    transfer = re.compile(r'\b(?:callq?|jmpq?|jalr?|j|tail|c\.(?:jalr?|j))\s+')
    branch_target = re.compile(r'\b([0-9a-f]+)\s+<([^>]+)>')
    relocation = re.compile(
        r'\b(R_RISCV_(?:CALL(?:_PLT)?|JAL|RVC_JUMP)|R_X86_64_(?:PLT32|PC32))\s+([^\s+@-]+)'
    )
    # A PC32 relocation also represents ordinary RIP-relative data accesses.
    # Require the relocation to address the disp32 field of a direct call/jump.
    rel32 = re.compile(r'^(?:e8|e9)(?:[ \t]+[0-9a-fA-F]{2}){4}[ \t]+(?:callq?|jmpq?)\s+')
    section = ''
    last_transfer_owner = None
    previous_instruction_in_section = False
    previous_rel32 = None
    for line in disassembly.splitlines():
        header = section_header.match(line)
        if header:
            section = header.group(1)
            last_transfer_owner = None
            previous_instruction_in_section = False
            previous_rel32 = None
            continue
        parsed = instruction.match(line)
        if not parsed:
            continue
        address = int(parsed.group(1), 16)
        rest = parsed.group(2)
        owners = [name for lo, hi, name in ranges[section] if lo <= address < hi]
        if len(owners) != 1:
            last_transfer_owner = None
            previous_instruction_in_section = False
            previous_rel32 = None
            continue
        owner = owners[0]
        reloc = relocation.search(rest)
        op = transfer.search(rest.split('R_', 1)[0])
        if reloc:
            kind, target = reloc.groups()
            x86_pc32_valid = False
            if kind == 'R_X86_64_PC32':
                if rest.lstrip().startswith('R_'):
                    location = address
                    expected = previous_rel32
                else:
                    field = re.search(r'\b([0-9a-fA-F]+):\s+R_X86_64_PC32\b', rest)
                    location = int(field.group(1), 16) if field else None
                    expected = (address + 1, owner) if rel32.match(rest) else None
                x86_pc32_valid = (location is not None and expected == (location, owner)
                                  and bool(re.match(r'-(?:0x)?4(?:\s|$)', rest[reloc.end():])))
            if (x86_pc32_valid if kind == 'R_X86_64_PC32' else
                    kind != 'R_X86_64_PLT32' or op
                    or (rest.lstrip().startswith('R_') and previous_instruction_in_section
                        and last_transfer_owner == owner)):
                if target.startswith('.L') and (section, target) in labels:
                    starts = {name for lo, _, name in ranges[section]
                              if lo == labels[section, target]}
                    if len(starts) == 1:
                        target = starts.pop()
                if re.fullmatch(r'[A-Za-z_.$][\w.$]*', target):
                    edges[owner][target] = line.strip()
        elif op:
            branch = branch_target.search(rest, op.end())
            if branch:
                destination, name = branch.groups()
                starts = {item for lo, _, item in ranges[section] if lo == int(destination, 16)}
                if name in function_names and name in starts:
                    edges[owner][name] = line.strip()
                elif name.startswith('.L') and len(starts) == 1:
                    edges[owner][starts.pop()] = line.strip()
        if not rest.lstrip().startswith('R_'):
            last_transfer_owner = owner if op else None
            previous_instruction_in_section = True
            previous_rel32 = (address + 1, owner) if rel32.match(rest) else None
    queue = deque([start])
    paths = {start: []}
    while queue:
        current = queue.popleft()
        if current == end:
            return paths[current]
        for destination, witness in edges[current].items():
            if destination not in paths:
                paths[destination] = paths[current] + [{'caller': current, 'callee': destination,
                                                         'witness': witness}]
                queue.append(destination)
    return []


def checked_content(ref):
    actual, content = d.snapshot_content(ref['path'])
    if actual != {key: ref[key] for key in ('path', 'resolvedPath', 'digest')}:
        raise ValueError(f'Captured artifact changed: {ref["path"]}')
    return content.raw


@lru_cache(maxsize=None)
def disassemble(raw, objdump):
    with TemporaryDirectory(prefix='gmp-l3-call-path-') as temp:
        path = Path(temp) / 'object.o'
        path.write_bytes(raw)
        result = subprocess.run([objdump, '-tdrw', str(path)], check=True,
                                capture_output=True, text=True, timeout=60)
    return result.stdout


def in_object_path(evidence, side, interface, caller, function, objdump):
    candidate = side['upstreamInterfaces'][interface]['path'][-1]['object']
    if 'offset' in candidate:
        archive = evidence['profiles'][side['profile']]['archive']
        raw = checked_content(archive)
        member = route.unique([item for item in archive_members(raw, readonly=True)
                               if item['headerOffset'] == candidate['offset']
                               and item['digest'] == candidate['digest']], 'LOCAL_CALL_ARCHIVE_MEMBER')
        raw = member['bytes']
    else:
        raw = checked_content(candidate)
    path = named_call_path(disassemble(raw, objdump), caller, function)
    relevant = re.compile(r'\b(?:' + '|'.join(map(re.escape, (caller, function))) + r')\b')
    excerpt = [line.strip() for line in disassemble(raw, objdump).splitlines()
               if relevant.search(line)]
    return {'object': candidate, 'path': path, 'confirmed': bool(path), 'relevantLines': excerpt}


def mod1_preprocessed_evidence(inventory):
    """Read the frozen RV64 input. Native x86 build facts come from its own ELF."""
    records = {}
    pattern = re.compile(r'\b(?:__gmpn_)?mod_1(?:s_[234]p|_1p)(?:_cps)?\s*\(')
    for subject in inventory['subjects']:
        evidence = subject.get('evidence')
        fragment = subject.get('fragmentId') or ''
        if not evidence or '/mpn/generic/mod_1.c:' not in fragment:
            continue
        ref = evidence['source']
        key = (subject['route'], subject['contextIdentity'], ref['digest'])
        if key in records:
            continue
        lines = checked_content(ref).decode(errors='replace').splitlines()
        hits = [n for n, line in enumerate(lines) if pattern.search(line)]
        rows = sorted({i for n in hits for i in range(max(0, n - 2), min(len(lines), n + 3))})
        records[key] = {'route': subject['route'], 'contextIdentity': subject['contextIdentity'],
                        'input': ref, 'matches': len(hits),
                        'excerpt': [{'line': n + 1, 'text': lines[n]} for n in rows]}
    return list(records.values())


def decision(source_file, function, reviewed, purpose, contract):
    return {'sourceFile': source_file, 'enclosingFunction': function,
            'subjectIdentities': sorted(reviewed),
            'boundary': f'Captured RV64 and x86-64 contexts for {purpose}. '
                        'Named calls and link evidence do not establish runtime coverage.',
            'dimensions': {key: {'decision': 'not_required',
                                 'basis': f'https://gmplib.org/manual/{contract} documents {purpose}. '
                                          'The reviewed captured caller and callee binding is in the '
                                          'ordinary API scope; no applicable L3 requirement is declared '
                                          f'for {key} in this experiment.'}
                           for key in sorted(audit.SUPPORTED)}}


def review_calls(args, inventory, prior, upstream, prior_review):
    if upstream['inventory'] != prior['inventory']:
        raise ValueError('Upstream evidence uses a different inventory')
    wanted = audit.index(prior_review['deferredGroups'], lambda row: row['enclosingFunction'])
    if wanted.keys() != RULES.keys() or sum(len(g['subjectIdentities']) for g in wanted.values()) != 12:
        raise ValueError('Expected the three Phase288 deferred groups and twelve instances')
    queue = audit.index(upstream['groups'], lambda row: row['enclosingFunction'])
    roster_ref, roster = audit.frozen_input(inventory['roster']['path'], route.PLAN, 'rosterIdentity')
    if roster_ref != inventory['roster']:
        raise ValueError('Frozen roster changed')
    d.verify_snapshot(roster['campaign'])
    tasks = audit.index(roster['contexts'], lambda row: row['contextIdentity'])
    statuses = {row['subjectIdentity']: row['status'] for row in prior['candidates']}
    groups, findings = [], []
    for function, group in wanted.items():
        caller, contract, purpose = RULES[function]
        instances = queue[function]['instances']
        identities = set(group['subjectIdentities'])
        if ({row['subjectIdentity'] for row in instances} != identities or
                any(statuses[key] != 'applicability_inconclusive' for key in identities)):
            raise ValueError('Deferred function membership or prior qualification changed')
        contexts = defaultdict(list)
        for row in instances:
            contexts[row['route'], row['contextIdentity']].append(row)
        reviewed = set()
        for (kind, cid), rows in contexts.items():
            task = tasks[cid]
            admitted = {item['occurrenceIdentity'] for item in task['instances'] if item['route'] == kind}
            frozen_subjects = {item['subjectIdentity']: item for item in inventory['subjects']
                               if item['contextIdentity'] == cid and item['route'] == kind}
            subjects = [item['subjectIdentity'] for item in rows]
            if any(key not in frozen_subjects
                   or frozen_subjects[key]['occurrenceIdentity'] not in admitted for key in subjects):
                raise ValueError('Review subject differs from the frozen route')
            try:
                if any(set(item['sides']) != {'source', 'target'} or
                       any(side['status'] != 'no_named_dependency_detected'
                           for side in item['sides'].values()) for item in rows):
                    raise ValueError('Prior secure-route screening is incomplete for this context')
                if function == '__gmpn_mod_1s_4p_cps':
                    if kind == 'shared':
                        sides = route.shared_binding(roster['campaign']['path'], task, caller,
                                                     function, args.readelf,
                                                     related_prefix='__gmpn_mod_1')
                    else:
                        static = [item for item in task['instances'] if item['route'] == 'static']
                        sides = route.static_binding(static, cid, caller, function,
                                                     args.readelf,
                                                     related_prefix='__gmpn_mod_1')['sides']
                    confirmed = all(value['status'] == BOUND for value in sides.values())
                else:
                    if any(item['sides'] != rows[0]['sides'] for item in rows[1:]):
                        raise ValueError('Instances in the same route disagree on upstream evidence')
                    tools = {'source': args.source_objdump, 'target': args.target_objdump}
                    sides = {side: in_object_path(upstream, value, group['reviewedInterface'],
                                                  caller, function, tools[side])
                             for side, value in rows[0]['sides'].items()}
                    confirmed = all(value['confirmed'] for value in sides.values())
            except (KeyError, OSError, ValueError, subprocess.SubprocessError) as exc:
                sides = {'issue': str(exc)}
                confirmed = False
            if confirmed:
                reviewed.update(subjects)
            findings.append({'function': function, 'route': kind, 'contextIdentity': cid,
                             'subjectIdentities': subjects, 'confirmed': confirmed, 'sides': sides})
        if reviewed:
            groups.append(decision(group['sourceFile'], function, reviewed, purpose, contract))
    d.verify_snapshots([roster_ref, roster['campaign']])
    return {'reviewer': 'Phase290 GMP named-call contract review', 'groups': groups}, findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--prior-qualification', required=True, type=Path)
    parser.add_argument('--upstream-evidence', required=True, type=Path)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--readelf', default='readelf')
    parser.add_argument('--source-objdump', default='riscv64-linux-gnu-objdump')
    parser.add_argument('--target-objdump', default='objdump')
    args = parser.parse_args()
    try:
        inv_ref, inventory = audit.frozen_input(args.inventory, audit.INVENTORY, 'inventoryIdentity')
        prior_ref, prior = audit.frozen_input(args.prior_qualification, audit.RESULT, 'qualificationIdentity')
        if prior['inventory'] != inv_ref:
            raise ValueError('Prior qualification belongs to a different inventory')
        evidence_ref = d.snapshot(args.upstream_evidence)
        prior_review = d.read(Path(__file__).with_name('gmp_l3_single_interface_review.json'))
        review, findings = review_calls(args, inventory, prior,
                                         d.strict_json(checked_content(evidence_ref)), prior_review)
        args.output.mkdir()
        evidence_path = args.output / 'call-evidence.json'
        review_path = args.output / 'group-review.json'
        mod1_inputs = mod1_preprocessed_evidence(inventory)
        audit.write(evidence_path, {'upstream': evidence_ref, 'prior': prior_ref, 'contexts': findings,
                                    'rv64Mod1PreprocessedInputs': mod1_inputs})
        audit.write(review_path, review)
        selected = {key for group in review['groups'] for key in group['subjectIdentities']}
        result = args.output / 'qualification-run'
        subprocess.run([
            sys.executable, str(Path(__file__).with_name('batch_l3_qualification_review.py')),
            '--inventory', str(args.inventory), '--prior-qualification', str(args.prior_qualification),
            '--group-review', str(review_path), '--source-root', str(args.source_root),
            '--additional-evidence', str(evidence_path), '--additional-evidence',
            str(args.upstream_evidence), '--output', str(result),
        ], check=True)
        path = result / 'qualification.json'
        _, value = audit.frozen_input(path, audit.RESULT, 'qualificationIdentity')
        before = audit.index(prior['candidates'], lambda row: row['subjectIdentity'])
        after = audit.index(value['candidates'], lambda row: row['subjectIdentity'])
        if (len(after) != 341 or before.keys() != after.keys()
                or {key for key in before if before[key] != after[key]} != selected
                or any(after[key]['status'] != 'not_applicable' for key in selected)
                or value['observationExecuted']):
            raise ValueError('Full replay changed unexpected qualification results')
        d.verify_snapshots([inv_ref, prior_ref, evidence_ref, *(row['input'] for row in mod1_inputs)])
        print(json.dumps({'reviewed': len(selected), 'pendingAmongTwelve': 12 - len(selected),
                          'statusCounts': dict(Counter(row['status'] for row in after.values()))}))
        print(path.resolve())
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f'GMP single-interface call review error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
