#!/usr/bin/env python3
"""Collect function-cache evidence for the retained shared GMP division pilot."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import sys

import prepare_gmp_l3_cache_admission as admission
import resolve_gmp_l3_pilot_sites as sites
from riscv2x86_py import l3_function_cache_pattern as cache
from riscv2x86_py import l3_qemu_backend
from riscv2x86_py.l3_trace_support import Elf

audit, d, require = admission.audit, admission.d, admission.require
SIDES = admission.SIDES
DIVIDE = '__gmpn_sec_pi1_div_r'
ROOT = Path(__file__).resolve().parents[1]


def expected_remainder(trial):
    limbs = [(0x123456789ABCEDF1 * (i + 1) + trial * 65537) % (1 << 64) for i in range(8)]
    numerator = sum(value << (64 * i) for i, value in enumerate(limbs))
    divisor = (0x9ABCDEF033446688 << 64) | (0xF234567811222333 + trial)
    value = numerator % divisor
    operand = d.identity({'numeratorLimbs': limbs, 'divisor': divisor})
    return operand, (value & ((1 << 64) - 1), value >> 64)


def parse_output(text):
    lines = [line.split() for line in text.splitlines()]
    require(len(lines) == 3 and len(lines[0]) == 6 and lines[0][0] == 'LAYOUT', 'Harness layout unavailable')
    bias, numerator, denominator, scratch = (int(x, 16) for x in lines[0][1:5])
    scratch_size = int(lines[0][5])
    require(bias > 0 and bias % 4096 == 0 and all(p > 0 and p % 64 == 0 for p in (numerator, denominator, scratch))
            and len({numerator, denominator, scratch}) == 3 and 0 <= scratch_size <= 256,
            'Harness layout or scratch extent invalid')
    for i, row in enumerate(lines[1:]):
        require(len(row) == 4 and row[:2] == ['VALUE', str(i)]
                and tuple(int(x, 16) for x in row[2:]) == expected_remainder(i)[1],
                'GMP control input disagrees with independent remainder calculation')
    return bias, {'numeratorBase': numerator, 'divisorBase': denominator, 'scratchBase': scratch,
                  'scratchLimbs': scratch_size, 'numeratorLimbs': 8, 'divisorLimbs': 2,
                  'lineBytes': 64, 'modeledInitialState': 'empty_per_call'}


def parse_trace(text, side, cookie, bias, entry, after, layout):
    rows = [line.split() for line in text.splitlines()]
    arch = 'riscv64' if side == 'source' else 'x86_64'
    require(rows and rows[0] == ['H', arch, f'{cookie:x}'], 'Trace header or token differs')
    samples, events = [], None
    state, event_count = 'A', 0
    for row_index, row in enumerate(rows[1:], 1):
        i = len(samples)
        if row == ['F', '2', str(event_count), '0'] and i == 2 and state == 'A' and row_index == len(rows) - 1:
            return samples
        require(bool(row) and i < 2 and (row[0] == 'M' or row[0] == state), 'Incomplete or unordered function trace')
        require(len(row) >= 2 and row[1] == str(i), 'Trace sample index differs')
        if row[0] == 'A':
            require(row == ['A', str(i), f'{bias:x}'], 'Loaded image address differs')
            state = 'B'
        elif row[0] == 'B':
            require(row == ['B', str(i), f'{entry + bias:x}'], 'Probe did not enter the bound function')
            state, events = 'E', []
        elif row[0] == 'M':
            require(state == 'E' and len(row) == 6 and row[5] in ('R', 'W'),
                    'Memory event outside active boundary')
            pc, addr, size = int(row[2], 16), int(row[3], 16), int(row[4])
            require(pc > 0 and addr > 0 and size in (1, 2, 4, 8, 16, 32, 64), 'Invalid memory event')
            # Addresses are compared within this one guest process, whose layout is fixed.
            # Treat the guest address space as one modeled, line-aligned object.
            events.append({'object': 'guest-virtual-address-space', 'offset': addr,
                           'size': size, 'access': 'write' if row[5] == 'W' else 'read'})
            event_count += 1
        elif row[0] == 'E':
            require(len(row) == 4 and int(row[2], 16) == after,
                    'Probe did not reach the pinned post-call checkpoint')
            require(int(row[3], 16) == 3 and events, 'A group site or the observed memory stream is missing')
            samples.append({'operandIdentity': expected_remainder(i)[0],
                            'setupIdentity': d.identity({'loadBias': bias, **layout}), 'events': events})
            state = 'A'
    raise ValueError('Function trace did not close both calls with a valid footer')


def build(command, cwd):
    return admission.machine.project.command(command, cwd, {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                                             cwd / 'build-log', 120)


def run_side(side, row, backend, plugin, cookie, root, timeout):
    root.mkdir()
    fact = row['sides'][side]
    binary = root / 'divide-probe'
    harness = ROOT / 'experiment/gmp_l3_shared_division_harness.c'
    compiler = backend[side + 'Compiler']
    flags = ['-march=rv64gc', '-mabi=lp64d'] if side == 'source' else []
    require(build([compiler, *flags, '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-O2',
                   '-fno-pie', '-no-pie', str(harness), '-ldl', '-o', str(binary)], root) == (0, None),
            'Harness build failed')
    harness_ref, harness_content = d.snapshot_content(binary)
    harness_elf = d.parse(harness_content, readonly=True)
    require(harness_elf['elfType'] == 2 and harness_elf['machine'] == admission.machine.MACHINES[side],
            'Expected the fixed-address harness for this architecture')
    elf = Elf(binary)
    after, _, section, _ = elf.symbol('gmp_l3_after_division')
    start, size, call_section, _ = elf.symbol('invoke_division')
    require(start < after < start + size and section == call_section, 'Invalid post-call checkpoint')
    artifact = fact['linkedArtifact']
    interval = fact['linkedRanges'][DIVIDE][0]
    text, argv = sites.linked_disassembly(artifact, fact['tool'], side, DIVIDE, interval)
    require(fact['linkedSites'] == sites.multiply_sites(text, side), 'Linked site encodings differ')
    trace = root / 'function-trace.log'
    require(all(',' not in str(p) for p in (plugin, trace)), 'Ambiguous plugin path')
    offsets = ':'.join(f"{s['address']:x}" for s in fact['linkedSites'])
    options = (f'{plugin},root={interval[0]:x},after={after:x},'
               f'sites={offsets},cookie={cookie:x},output={trace}')
    command = [backend[side + 'Executor'], *backend[side + 'RunnerArguments'], '-plugin', options,
               str(binary), artifact['path'], f'{cookie:x}']
    probe = root / 'probe-log'
    code, failure = admission.machine.project.command(command, root, {'LC_ALL': 'C'}, probe, timeout)
    require(code == 0 and failure is None and not (probe / 'stderr.log').read_bytes(), 'Function probe did not complete cleanly')
    bias, layout = parse_output((probe / 'stdout.log').read_text())
    require(trace.stat().st_size <= 16 * 1024 * 1024, 'Function trace exceeds read budget')
    samples = parse_trace(trace.read_text(), side, cookie, bias, interval[0], after, layout)
    d.verify_snapshot(harness_ref)
    return samples, {'linkedArtifact': artifact, 'loadBias': bias, 'layout': layout, 'root': interval,
                     'postCallCheckpoint': after, 'linkedDisassemblyCommand': argv, 'comparisonInputs': [
                         d.snapshot(p) for p in (binary, trace, root / 'build-log/execution.json',
                           probe / 'execution.json', probe / 'stdout.log', probe / 'stderr.log')]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('pilot-sites', 'backend', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()
    try:
        require(1 <= args.timeout <= 600, 'Invalid timeout')
        pref, plan = audit.frozen_input(args.pilot_sites, 'riscv2x86.gmp-l3-pilot-linked-sites.v1',
                                        'pilotLinkedSitesIdentity')
        selected = [row for row in plan['pilots'] if row['route'] == 'shared' and row['function'] == DIVIDE]
        require(len(selected) == 1, 'Expected one shared secure remainder pilot')
        row = selected[0]
        require(all(row['sides'][s]['status'] == 'byte_matched_group_sites' for s in SIDES),
                'Shared pilot linked sites are incomplete')
        bref = d.snapshot(args.backend)
        backend = l3_qemu_backend.validate_backend(bref['path'])
        headers = [Path(path) for path in backend['files'] if path.endswith('/include/qemu/qemu-plugin.h')]
        require(len(headers) == 1, 'Pinned QEMU plugin header unavailable')
        root = args.output.resolve()
        root.mkdir()
        plugin = root / 'function-cache-trace.so'
        source = ROOT / 'runtime/l3_qemu_function_cache_trace.c'
        require(build([backend['targetCompiler'], '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
                       '-I', str(headers[0].parents[1]), str(source), '-o', str(plugin)], root) == (0, None),
                'Function observer build failed')
        reports, traces, errors = {}, {}, {}
        cookie = 0xBA0000000000 | secrets.randbits(40)
        for side in SIDES:
            try:
                traces[side], reports[side] = run_side(side, row, backend, plugin, cookie, root / side, args.timeout)
            except (OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError) as exc:
                errors[side] = str(exc)
        comparison = cache.compare(traces, line_bytes={s: 64 for s in SIDES}) if not errors else None
        d.verify_snapshots([pref, bref, *(r for v in reports.values()
                            for r in [v['linkedArtifact'], *v['comparisonInputs']])])
        l3_qemu_backend.validate_backend(bref['path'])
        result = d.seal({'schemaVersion': 'riscv2x86.gmp-l3-shared-division-pilot.v1',
            'inputs': [pref, bref, d.snapshot(source), d.snapshot(ROOT / 'experiment/gmp_l3_shared_division_harness.c'),
                       d.snapshot(plugin), d.snapshot(root / 'build-log/execution.json')],
            'subjectIdentity': row['subjectIdentity'], 'editGroupSubjectIdentities': row['editGroupSubjectIdentities'],
            'reports': reports, 'errors': errors, 'comparison': comparison,
            'claimScope': 'same-layout_two-input_modeled-line-pattern_from_pi1_entry_through_wrapper_return',
            'physicalMicroarchitectureClaimed': False, 'formalValidationResult': False}, 'pilotResultIdentity')
        output = root / 'pilot-result.json'
        audit.write(output, result)
        print(json.dumps({'observedSides': list(reports), 'errors': errors,
                          'platformResults': {s: r['status'] for s, r in comparison['platformComparisons'].items()}
                              if comparison else {},
                          'formalValidationResult': False}))
        print(output)
        return 0 if not errors else 3
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f'GMP shared division L3 pilot error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
