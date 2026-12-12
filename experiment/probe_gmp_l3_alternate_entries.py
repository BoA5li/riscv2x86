#!/usr/bin/env python3
"""Probe official alternate GMP entries with pinned shared candidates and separate scope."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import plan_gmp_l3_alternate_entries as plan

d, audit, require = plan.d, plan.audit, plan.require
paths, SIDES, scope = plan.paths, plan.SIDES, plan.scope
SCHEMA = 'riscv2x86.gmp-l3-alternate-entry-plan.v1'


def read_elf(ref):
    actual, content = d.snapshot_content(ref['path'])
    require(actual == ref, 'Executable or DSO changed')
    return d.parse(content, readonly=True)


def expected_path(test, row, anchor):
    if test == 't-minvert' and anchor['reason'] == 'reviewed_translation_branch_not_taken_in_test_scope':
        return ['bit_size', '__gmpn_sizeinbase']
    if test == 't-div' and anchor['reason'] == 'reviewed_local_callee_of_paired_functional_test_scope':
        parent = paths.LOCAL_PARENT.get(row['function'])
        return ['__gmpn_div_qr_2'] if parent == '__gmpn_div_qr_2' else None
    entry = anchor.get('testEntryScopeReview', {})
    if (anchor['reason'] == 'reviewed_paired_functional_test_scope' and entry.get('testEntry') == test
            and set(entry['notRequired']) == audit.SUPPORTED):
        chain = entry['path']
        return chain if chain and chain[-1] == row['function'] else None
    return None


def exact_path(graph, expected):
    owner = ('program', 'main')
    result = []
    for name in expected:
        choices = [(node, edge) for node, edge in graph.get(owner, {}).items() if node[1] == name]
        if len(choices) != 1:
            return None
        owner, edge = choices[0]
        result.append(edge)
    return result if owner[0] == 'library' else None


def run_side(group, side, root, settings, case, tools, timeout):
    program = group['programs'][side]['program']
    library = group['libraries'][side]
    d.verify_snapshot(group['programs'][side]['captureRecord'])
    program_elf, library_elf = read_elf(program), read_elf(library)
    soname = library_elf['soname']
    require(program_elf['machine'] == library_elf['machine'] == paths.machine.MACHINES[side]
            and library_elf['elfType'] == 3 and soname in program_elf['needed']
            and Path(soname).name == soname, 'Incompatible alternate program and candidate DSO')
    require(program_elf['interpreter'] and program_elf['interpreter'].startswith('/'),
            'Missing absolute ELF interpreter')
    loader_path = Path(program_elf['interpreter'])
    if side == 'source':
        loader_path = Path(settings['runtimePrefix']) / str(loader_path).lstrip('/')
    loader = d.snapshot(loader_path)
    require(read_elf(loader)['machine'] == program_elf['machine'], 'Unexpected loader architecture')
    root.mkdir()
    staging = root / 'library'
    staging.mkdir()
    alias = staging / soname
    alias.symlink_to(library['resolvedPath'])
    require(d.snapshot(alias)['digest'] == library['digest'], 'Candidate SONAME staging differs')
    env = {'LC_ALL': 'C', **case['environmentOverrides']}
    require(not any(var.startswith(('LD_', 'QEMU_')) for var in env), 'Unexpected loader settings in captured case')
    prefix = [loader['path']]
    if side == 'source':
        d.verify_snapshot(settings['qemu'])
        prefix = [settings['qemu']['path'], '-L', settings['runtimePrefix'], *prefix]
    invocation = [*prefix, '--inhibit-rpath', '', '--library-path', str(staging)]
    list_folder = root / 'loader-list'
    code, failure = paths.machine.project.command([*invocation, '--list', program['path']], root, env,
                                                  list_folder, timeout)
    listing = (list_folder / 'stdout.log').read_text(errors='replace')
    pattern = re.compile(r'^\s*' + re.escape(soname) + r'\s+=>\s+(.*?)\s+\(0x[0-9a-fA-F]+\)\s*$', re.M)
    loaded = pattern.findall(listing)
    require(failure is None and code == 0 and len(loaded) == 1
            and Path(loaded[0]).resolve() == Path(library['resolvedPath']), 'Loader selected a different GMP')
    if side == 'source':
        invocation[3:3] = ['-E', 'LD_DEBUG=bindings']
    else:
        env = {**env, 'LD_DEBUG': 'bindings'}
    probe = root / 'bindings'
    code, failure = paths.machine.project.command([*invocation, program['path'], *case['arguments']], root,
                                                  env, probe, timeout)
    receipts = paths.binds((probe / 'stderr.log').read_text(errors='replace'),
                          {'program': program, 'library': library}, root)
    require(failure is None and code in case['expectedExitCodes']
            and any(a == 'program' and b == 'library' for a, b, _ in receipts),
            'Official test failed or no bindings to the candidate were recorded')
    images = {'program': program, 'library': library}
    graphs = {role: paths.linked.scan((d.identity(ref), side, ref), tools, timeout) for role, ref in images.items()}
    graph = paths.bound_graph(graphs, receipts)
    refs = [loader, program, library, d.snapshot(alias), *[
        d.snapshot(folder / name) for folder in (list_folder, probe)
        for name in ('execution.json', 'stdout.log', 'stderr.log')]]
    d.verify_snapshots(refs)
    return graph, {'provider': library, 'program': program, 'bindingCount': len(receipts),
                   'probeRecords': refs}


def probe_group(group, rows, root, settings, case, tools, timeout):
    root.mkdir()
    facts, reports, errors = {}, {}, {}
    for side in SIDES:
        try:
            facts[side], reports[side] = run_side(group, side, root / side, settings, case, tools, timeout)
        except (OSError, TypeError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            errors[side] = str(exc)
    results = []
    for item in group['subjects']:
        original = rows[item['subjectIdentity']]
        anchor = rows[item['staticAnchor']]
        require(original['status'] == 'applicability_inconclusive' and anchor['status'] == 'not_applicable'
                and original['fragmentId'] == anchor['fragmentId'] == item['fragmentId'],
                'Alternate-entry subjects differ from the reviewed roster')
        expected = expected_path(group['testEntry'], item, anchor)
        pair = {}
        for side in SIDES:
            require(item['sharedInputs'][side]['digest'] == item['staticInputs'][side]['digest'],
                    'Alternate entry uses a different translation input')
            d.verify_snapshots([item['sharedInputs'][side], item['staticInputs'][side]])
            if side in facts and expected:
                pair[side] = exact_path(facts[side], expected)
                parent = paths.LOCAL_PARENT.get(item['function'])
                if parent == expected[-1]:
                    body = paths.local.body(paths.local.checked_text(item['sharedInputs'][side]), parent)
                    if not re.search(r'\b' + re.escape(item['function']) + r'\s*\(', body or ''):
                        pair[side] = None
        covered = all(pair.get(side) for side in SIDES)
        status = ('not_applicable' if covered else 'applicability_inconclusive')
        results.append({**item, 'supplementaryStatus': status, 'pairedPaths': pair, 'expectedPath': expected,
                        'scope': 'reviewed_official_alternate_test_path_only'})
    return {'contextIdentity': group['contextIdentity'], 'testEntry': group['testEntry'],
            'sides': reports, 'errors': errors, 'subjects': results, 'probeDirectory': str(root)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('plan', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()
    try:
        require(1 <= args.jobs <= 16 and 1 <= args.timeout <= 600, 'Invalid parallelism or timeout')
        pref, report = audit.frozen_input(args.plan, SCHEMA, 'alternateEntryPlanIdentity')
        qualified = report['qualification']
        qref, qual = audit.frozen_input(qualified['path'], audit.RESULT, 'qualificationIdentity')
        require(qref == qualified and report['scope'] == 'supplementary_entry_plan_only', 'Unexpected plan scope')
        pinned = report['inputs'][4]
        sref, batch = audit.frozen_input(pinned['path'], scope.static.SCHEMA, 'batchResultIdentity')
        require(sref == pinned, 'Captured test settings differ')
        settings = batch['settings']
        case = paths.machine.project.validate_cases(settings['cases'])[0]
        rows = scope.screen.index(qual['candidates'], 'subjectIdentity')
        groups = report['groups']
        subjects = [item['subjectIdentity'] for g in groups for item in g['subjects']]
        require(not report['unmapped'] and len(subjects) == len(set(subjects)) ==
                report['summary']['subjects'] and all(g['status'] == 'paired_dynamic_entry_available' for g in groups),
                'Alternate entries are incomplete or ambiguous')
        tools = {}
        for side, name in zip(SIDES, ('riscv64-linux-gnu-objdump', 'objdump')):
            tool = shutil.which(name)
            require(tool is not None, 'Missing disassembler ' + name)
            tools[side] = d.snapshot(tool)
        output = args.output.resolve()
        output.mkdir()
        refs = [pref, qref, sref, settings['qemu'], *tools.values()]
        d.verify_snapshots(refs)

        def run(job):
            idx, group = job
            return probe_group(group, rows, output / f'group-{idx:03}', settings, case, tools, args.timeout)

        with ThreadPoolExecutor(max_workers=args.jobs) as workers:
            results = list(workers.map(run, enumerate(groups, 1)))
        d.verify_snapshots(refs)
        counts = Counter(item['supplementaryStatus'] for g in results for item in g['subjects'])
        summary = {'subjects': len(subjects), 'contexts': len(groups),
                   'groupsWithPairedProviderEvidence': sum(len(g['sides']) == 2 for g in results),
                   'successfulBindingProbeSides': sum(len(g['sides']) for g in results),
                   'supplementaryStatusCounts': dict(counts), 'observationExecuted': False}
        path = output / 'alternate-entry-results.json'
        audit.write(path, d.seal({'schemaVersion': 'riscv2x86.gmp-l3-alternate-entry-results.v1',
            'inputs': refs, 'originalQualificationIdentity': qual['qualificationIdentity'],
            'scope': 'supplementary_qualification_only', 'testCase': case,
            'summary': summary, 'groups': results}, 'alternateEntryResultsIdentity'))
        print(json.dumps(summary))
        print(path)
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'GMP alternate-entry probe error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
