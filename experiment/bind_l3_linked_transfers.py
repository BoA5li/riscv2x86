#!/usr/bin/env python3
"""Bind constant RV64 transfers to acquired function entries in the same ELF."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.program_machine_indirect import _key, _step, _value
from riscv2x86_py.program_machine_transfers import executable_window
from riscv2x86_py.program_machine_inventory import _select_symbol


TRANSFERS = {'CALLIND', 'BRANCHIND'}
CONTROL = TRANSFERS | {'CALL', 'BRANCH', 'CBRANCH', 'RETURN', 'CALLOTHER'}


def load(path):
    ref = d.snapshot(path)
    report = d.read(ref['path'])
    field = 'linkedRegionEvidenceIdentity'
    body = {k: v for k, v in report.items() if k != field}
    if report[field] != d.identity(body):
        legacy = {**body, 'decoders': {int(k): v for k, v in body['decoders'].items()}}
        if report[field] != d.identity(legacy):
            raise ValueError('Linked-region identity mismatch: ' + ref['path'])
    if report['schemaVersion'] != 'riscv2x86.l3-linked-region-evidence.v1':
        raise ValueError('Unexpected linked-region schema')
    d.verify_snapshot(ref)
    return ref, report


def constant_transfers(region):
    """Derive a target from a two-instruction straight-line suffix.

    Require the transfer instruction to have only the immediately preceding
    instruction as an incoming edge. Begin with unknown registers and memory.
    """
    cfg = region['controlPrerequisites']
    reachable = {tuple(row['node']) for row in cfg['nodes'] if row['reachable']}
    predecessors = defaultdict(set)
    for edge in cfg['edges']:
        origin, target = tuple(edge['source']), tuple(edge['target'])
        if origin in reachable:
            predecessors[target].add(origin)
    instructions = region['instructions']
    for previous, current in zip(instructions, instructions[1:]):
        pc = current['address']
        prev = previous['structuredPcode']
        ops = current['structuredPcode']
        ends = [n for n, op in enumerate(ops) if op['opcode'] in TRANSFERS]
        if not ends or (pc, 0) not in reachable:
            continue
        result = {'instructionAddress': pc, 'targetAddress': None}
        if (len(ends) != 1 or ends[0] != len(ops) - 1 or not prev
                or previous['address'] + previous['size'] != pc
                or tuple(cfg['entry']) == (pc, 0)
                or predecessors[pc, 0] != {(previous['address'], len(prev) - 1)}
                or any(op['opcode'] in CONTROL for op in [*prev, *ops[:-1]])
                or any(predecessors[pc, n] != {(pc, n - 1)} for n in range(1, len(ops)))):
            yield {**result, 'status': 'straight_line_binding_unproved'}
            continue
        state = {}
        for op in prev:
            state = _step(op, state)
        state = {key: value for key, value in state.items() if key[0] != 'unique'}
        for op in ops[:-1]:
            state = _step(op, state)
        args = ops[-1]['inputs']
        values = _value(args[0], state) if len(args) == 1 and _key(args[0]) else None
        yield {**result, 'opcode': ops[-1]['opcode'],
               'instructionBytes': [previous['bytes'], current['bytes']],
               'status': 'constant_target_derived' if values and len(values) == 1 else 'constant_target_unproved',
               'targetAddress': next(iter(values)) if values and len(values) == 1 else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--regions', action='append', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        inputs = [load(path) for path in args.regions]
        parents = {d.identity(report['machineEvidence']) for _, report in inputs}
        if len(parents) != 1:
            raise ValueError('Regions belong to different machine-evidence runs')
        refs = [ref for ref, _ in inputs]
        parent = inputs[0][1]['machineEvidence']
        d.verify_snapshot(parent)
        machine = d.read(parent['path'])
        d.checked(machine, 'machineImpactEvidenceIdentity')
        groups = {g['groupIdentity']: g for g in machine['functionGroups']}
        regions = {}
        callers = []
        images = {}
        for ref, report in inputs:
            for subject in report['subjects']:
                region = report['regions'][subject['regionIdentity']]
                link = groups[subject['groupIdentity']]['sides'][subject['side']]
                image = region['image']
                if image != link['linkedArtifact']:
                    raise ValueError('Region image differs from the Phase294 binding')
                if 'failure' in region:
                    continue
                key = (subject['groupIdentity'], subject['side'], region['functionSubject']['symbol']['value'])
                regions[key] = (ref, subject, region)
                if subject['route'] == 'static' and link['machine'] == 243:
                    callers.append((ref, subject, region))
        records = []
        for ref, subject, caller in callers:
            if not caller['linearByteDecodeComplete']:
                continue
            image = caller['image']
            if image['path'] not in images:
                images[image['path']] = d.snapshot_content(image['path'])
            current, content = images[image['path']]
            if current != image:
                raise ValueError('Linked image has changed')
            raw = content.raw
            elf = d.parse(content, readonly=True)
            if elf['machine'] != 243 or elf['elfType'] not in (2, 3):
                raise ValueError('Expected linked RV64 ELF')
            for item in caller['instructions']:
                window = executable_window(raw, item['address'])
                if window is None or window[:item['size']].hex() != item['bytes']:
                    raise ValueError('Caller bytes differ from the linked ELF')
            for row in constant_transfers(caller):
                address = row['targetAddress']
                callee = regions.get((subject['groupIdentity'], subject['side'], address))
                record = {**row, 'groupIdentity': subject['groupIdentity'], 'side': subject['side'],
                          'caller': caller['function'], 'image': image, 'callerReport': ref,
                          'calleeEffectsVerified': False}
                if callee:
                    callee_ref, binding, body = callee
                    symbol = _select_symbol(raw, elf, binding['function'], None)
                    if symbol != body['functionSubject']['symbol'] or body['image'] != image:
                        raise ValueError('Callee symbol differs from the linked ELF')
                    record.update(status='bound_to_acquired_function_entry',
                                  callee=binding['function'], calleeReport=callee_ref,
                                  calleeRegionIdentity=binding['regionIdentity'],
                                  calleeRegionClosed=body['structuralRegionClosed'])
                records.append(record)
        d.verify_snapshots([*refs, parent, *(ref for ref, _ in images.values())])
        counts = Counter(row['status'] for row in records)
        report = d.seal({'schemaVersion': 'riscv2x86.l3-linked-static-transfers.v1',
                         'regionReports': refs, 'machineEvidence': parent,
                         'summary': dict(counts), 'transfers': records,
                         'qualificationModified': False, 'observationExecuted': False},
                        'linkedTransferEvidenceIdentity')
        with args.output.open('x', encoding='utf-8') as out:
            json.dump(report, out, indent=2)
            out.write('\n')
        print(json.dumps(dict(counts)))
        for row in records:
            print(row['caller'], hex(row['instructionAddress']), row['status'], row.get('callee', ''))
        print(args.output.resolve())
        return 0
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f'L3 linked transfer binding error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
