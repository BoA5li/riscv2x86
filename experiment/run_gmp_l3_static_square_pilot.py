#!/usr/bin/env python3
"""Measure secure modular exponentiation through both archived square branches."""

import argparse
import json
from pathlib import Path
import secrets
import subprocess
import sys

import run_gmp_l3_shared_division_pilot as trace

d, audit, require, SIDES = trace.d, trace.audit, trace.require, trace.SIDES
SQUARE = '__gmpn_sqr_basecase'
POWM = '__gmpn_sec_powm'
# In both reviewed objects the second multiply site belongs to n == 1.
PROFILES = ((1, 2), (4, 1))
ROOT = trace.ROOT


def expected_powm(limbs, trial):
    bases = [0x134579BDF02468AB + i * 257 + trial * 17 for i in range(limbs)]
    moduli = [0xB13579BDF124689B + i * 256 + trial * 2 for i in range(limbs)]
    exponent = (0x89A3, 0xB61C)[trial]
    base = sum(limb << (64 * i) for i, limb in enumerate(bases))
    modulus = sum(limb << (64 * i) for i, limb in enumerate(moduli))
    value = pow(base, exponent, modulus)
    return d.identity({'base': bases, 'modulus': moduli, 'exponent': exponent}), [
        (value >> (64 * i)) & ((1 << 64) - 1) for i in range(limbs)]


def parse_output(text, limbs):
    rows = [line.split() for line in text.splitlines()]
    require(len(rows) == 3 and len(rows[0]) == 8 and rows[0][0] == 'LAYOUT', 'Invalid powm layout')
    addresses = [int(value, 16) for value in rows[0][1:6]]
    reported, scratch = map(int, rows[0][6:])
    require(reported == limbs and 0 < scratch <= 4096 and len(set(addresses)) == 5
            and all(address > 0 and address % 64 == 0 for address in addresses), 'Invalid fixed powm layout')
    for i, row in enumerate(rows[1:]):
        require(row[:2] == ['VALUE', str(i)] and [int(x, 16) for x in row[2:]] == expected_powm(limbs, i)[1],
                'GMP secure powm disagrees with the independent modular exponentiation calculation')
    return {'addresses': dict(zip(('result', 'base', 'exponent', 'modulus', 'scratch'), addresses, strict=True)),
            'operandLimbs': limbs, 'scratchLimbs': scratch, 'exponentBits': 16,
            'lineBytes': 64, 'modeledInitialState': 'empty_per_call'}


def prepare_side(row, side, backend, archived, harness, root):
    root.mkdir()
    fact = row['sides'][side]
    original = fact['linkedArtifact']
    old_text, _ = trace.sites.linked_disassembly(original, fact['tool'], side, SQUARE, fact['linkedRanges'][SQUARE][0])
    require(trace.sites.multiply_sites(old_text, side) == fact['linkedSites'], 'Archived linked square sites differ')
    binary, map_path = root / 'powm-probe', root / 'link.map'
    flags = ['-march=rv64gc', '-mabi=lp64d', '-Wl,--no-relax'] if side == 'source' else []
    require(trace.build([backend[side + 'Compiler'], *flags, '-std=gnu11', '-Wall', '-Wextra',
                         '-Werror', '-O2', '-fno-pie', '-no-pie', str(harness), archived['archive']['path'],
                         '-Xlinker', '-Map', '-Xlinker', str(map_path), '-o', str(binary)], root) == (0, None),
            'Static secure powm harness build failed')
    href, content = d.snapshot_content(binary)
    elf = d.parse(content, readonly=True)
    require(elf['elfType'] == 2 and elf['machine'] == trace.admission.machine.MACHINES[side],
            'Expected a fixed-address harness for the selected architecture')
    interval = trace.verify_archive_link(archived, elf, map_path, root, function=SQUARE)
    text, argv = trace.sites.linked_disassembly(href, fact['tool'], side, SQUARE, interval)
    linked = trace.sites.multiply_sites(text, side)
    require(trace.sites.paired_site_sets(fact['linkedSites'], linked, 2), 'Relinked square sites differ')
    symbols = trace.Elf(binary)
    entry, span, entry_section, kind = symbols.symbol(POWM)
    after, _, after_section, _ = symbols.symbol('gmp_l3_after_square_path')
    wrapper, size, wrapper_section, _ = symbols.symbol('invoke_square_path')
    require(entry > 0 and span > 0 and kind == 2 and entry_section != 0
            and wrapper < after < wrapper + size and after_section == wrapper_section,
            'Unbound secure powm entry or post-call checkpoint')
    refs = [href, original, archived['archive'], archived['object'], d.snapshot(map_path),
            d.snapshot(root / 'build-log/execution.json'), fact['tool']]
    d.verify_snapshots(refs)
    return {'program': href, 'entry': entry, 'postCallCheckpoint': after,
            'squareFunctionRange': interval, 'squareSites': linked, 'artifactRefs': refs,
            'linkedDisassemblyCommand': argv}


def observe(side, data, backend, plugin, limbs, mask, root, timeout):
    root.mkdir()
    cookie = 0xBA0000000000 | secrets.randbits(40)
    path = root / 'function-trace.log'
    require(all(',' not in str(p) for p in (plugin, path)), 'Ambiguous plugin path')
    offsets = ':'.join(f"{site['address']:x}" for site in data['squareSites'])
    options = (f"{plugin},root={data['entry']:x},after={data['postCallCheckpoint']:x},"
               f'sites={offsets},cookie={cookie:x},output={path}')
    command = [backend[side + 'Executor'], *backend[side + 'RunnerArguments'], '-plugin', options,
               data['program']['path'], f'{cookie:x}', str(limbs)]
    folder = root / 'probe-log'
    code, failure = trace.admission.machine.project.command(command, root, {'LC_ALL': 'C'}, folder, timeout)
    require(code == 0 and failure is None and not (folder / 'stderr.log').read_bytes(),
            'Secure powm execution did not complete cleanly')
    layout = parse_output((folder / 'stdout.log').read_text(), limbs)
    require(path.stat().st_size <= 16 * 1024 * 1024, 'Secure powm trace exceeds read budget')
    samples = trace.parse_trace(path.read_text(), side, cookie, 0, data['entry'],
                                data['postCallCheckpoint'], layout, expected_mask=mask,
                                operand_identity=lambda i: expected_powm(limbs, i)[0])
    refs = [d.snapshot(f) for f in (path, folder / 'execution.json', folder / 'stdout.log', folder / 'stderr.log')]
    d.verify_snapshots([*data['artifactRefs'], *refs])
    return samples, {'layout': layout, 'comparisonInputs': refs, 'observedSiteMask': mask}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('pilot-sites', 'backend', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()
    try:
        require(1 <= args.timeout <= 600, 'Invalid timeout')
        pref, plan = audit.frozen_input(args.pilot_sites, 'riscv2x86.gmp-l3-pilot-linked-sites.v1',
                                        'pilotLinkedSitesIdentity')
        matches = [r for r in plan['pilots'] if r['function'] == SQUARE and r['route'] == 'static']
        require(len(matches) == 1, 'Expected one static secure powm pilot')
        row = matches[0]
        require(all(row['sides'][s]['status'] == 'byte_matched_group_sites'
                    and row['sides'][s]['observationBoundary'] == POWM for s in SIDES),
                'Square edit sites or secure powm boundary are incomplete')
        archived, prereqs = trace.archived_static_builds(plan, row, function=SQUARE)
        bref = d.snapshot(args.backend)
        backend = trace.l3_qemu_backend.validate_backend(bref['path'])
        headers = [Path(path) for path in backend['files'] if path.endswith('/include/qemu/qemu-plugin.h')]
        require(len(headers) == 1, 'Pinned QEMU plugin header unavailable')
        root = args.output.resolve()
        root.mkdir()
        src = ROOT / 'runtime/l3_qemu_function_cache_trace.c'
        harness = ROOT / 'experiment/gmp_l3_static_square_harness.c'
        plugin = root / 'function-cache-trace.so'
        require(trace.build([backend['targetCompiler'], '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                             '-fPIC', '-shared', '-I', str(headers[0].parents[1]),
                             str(src), '-o', str(plugin)], root) == (0, None), 'Observer build failed')
        prepared, build_errors = {}, {}
        for side in SIDES:
            try:
                prepared[side] = prepare_side(row, side, backend, archived[side], harness, root / side)
            except (OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError) as exc:
                build_errors[side] = str(exc)
        results = []
        for limbs, mask in PROFILES:
            reports, samples, errors = {}, {}, dict(build_errors)
            for side, data in prepared.items():
                try:
                    samples[side], reports[side] = observe(side, data, backend, plugin, limbs, mask,
                                                           root / side / f'limbs-{limbs}', args.timeout)
                except (OSError, TypeError, KeyError, ValueError, subprocess.SubprocessError) as exc:
                    errors[side] = str(exc)
            comparison = trace.cache.compare(samples, line_bytes={side: 64 for side in SIDES}) if not errors else None
            results.append({'operandLimbs': limbs, 'expectedSiteMask': mask, 'reports': reports,
                            'errors': errors, 'comparison': comparison})
        refs = [pref, bref, *prereqs, *(d.snapshot(path) for path in (
            src, harness, plugin, root / 'build-log/execution.json'))]
        d.verify_snapshots([*refs, *(ref for side in prepared.values() for ref in side['artifactRefs']),
                            *(ref for profile in results for side in profile['reports'].values()
                              for ref in side['comparisonInputs'])])
        trace.l3_qemu_backend.validate_backend(bref['path'])
        payload = {'schemaVersion': 'riscv2x86.gmp-l3-static-square-pilot.v1', 'inputs': refs,
                   'subjectIdentity': row['subjectIdentity'],
                   'editGroupSubjectIdentities': row['editGroupSubjectIdentities'],
                   'scope': 'same-layout_two-input_modeled-line-pattern_from_secure_powm_entry',
                   'prepared': prepared, 'profiles': results,
                   'physicalMicroarchitectureClaimed': False, 'formalValidationResult': False}
        report = root / 'pilot-result.json'
        audit.write(report, d.seal(payload, 'pilotResultIdentity'))
        print(json.dumps({'profiles': [{
            'operandLimbs': r['operandLimbs'], 'observedSides': list(r['reports']), 'errors': r['errors'],
            'platformResults': {s: p['status'] for s, p in r['comparison']['platformComparisons'].items()}
                if r['comparison'] else {},
        } for r in results], 'formalValidationResult': False}))
        print(report)
        return 3 if any(r['errors'] for r in results) else 0
    except (OSError, KeyError, TypeError, ValueError) as exc:
        print(f'GMP static square L3 pilot error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
