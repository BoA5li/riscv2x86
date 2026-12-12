#!/usr/bin/env python3
"""Collect paired named test-entry paths from retained builds, by linked image."""

import argparse
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import collect_l3_machine_impact as machine
import screen_l3_associations as screening

d = machine.d
SIDES = ('source', 'target')
# Only numeric direct machine transfers. In particular an annotated JALR
# register target is kept outside this direct-path search.
DIRECT = re.compile(r'^\s*([0-9a-fA-F]+):\s*(?:[0-9a-fA-F]{2,16}\s+)+'
                    r'(?:callq?|jmpq?|jal|j|c\.j|c\.jal)\s+'
                    r'(?:(?:ra|zero|x0|x1),\s*)?([0-9a-fA-F]+)\s+<([^>]+)>')


RV_WORD = re.compile(r'^\s*([0-9a-fA-F]+):\s+([0-9a-fA-F]{8})\s+')
TARGET_LABEL = re.compile(r'\b([0-9a-fA-F]+)\s+<([^>]+)>')


def signed(value, width):
    return value - (1 << width) if value >> (width - 1) else value


def riscv_pair(previous, current, line, raw):
    if previous is None:
        return None
    from riscv2x86_py.program_machine_transfers import executable_window

    pc0, upper = previous
    pc, jump = current
    register = (upper >> 7) & 31
    jump_link = (jump >> 7) & 31
    if (pc != pc0 + 4 or upper & 127 != 0x17 or jump & 0x707f != 0x67
            or not register or register != (jump >> 15) & 31 or jump_link not in (0, 1, 5)):
        return None
    for address, word in (previous, current):
        data = executable_window(raw, address)
        if data is None or data[:4] != word.to_bytes(4, 'little'):
            return None
    target = ((pc0 + signed(upper & 0xfffff000, 32)
               + signed(jump >> 20, 12)) & ((1 << 64) - 1)) & ~1
    label = TARGET_LABEL.search(line)
    if label is None or int(label[1], 16) != target:
        return None
    return pc, target, label[2]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def named_graph(listing, elf, raw, *, recover_rv64_pairs=True):
    from bisect import bisect_right
    candidates = defaultdict(set)
    for symbol in elf['staticSymbols'] + elf['dynamicSymbols']:
        if symbol['defined'] and symbol['type'] == 2 and symbol['size'] > 0:
            candidates[symbol['name']].add((symbol['value'], symbol['size']))
    functions = {name: next(iter(extents)) for name, extents in candidates.items()
                 if len(extents) == 1}
    ranges = sorted((addr, addr + size, name) for name, (addr, size) in functions.items())
    starts = [start for start, _, _ in ranges]
    furthest = []
    for _, end, _ in ranges:
        furthest.append(max(end, furthest[-1]) if furthest else end)
    edges = defaultdict(dict)
    imports = defaultdict(dict)
    jump_slots = {row['symbol'] for row in elf['relocations']
                  if row['type'] == {62: 7, 243: 5}[elf['machine']]}
    previous = None
    for line in listing.splitlines():
        match = DIRECT.match(line)
        pairing = None
        if elf['machine'] == 243 and recover_rv64_pairs:
            word = RV_WORD.match(line)
            if word:
                current = int(word[1], 16), int(word[2], 16)
                if current[1] & 127 == 0x67:
                    pairing = riscv_pair(previous, current, line, raw)
                previous = current
            else:
                previous = None
        if match:
            pc, target, name = match.groups()
            pc, target = int(pc, 16), int(target, 16)
        elif pairing is not None:
            pc, target, name = pairing
        else:
            continue
        i = bisect_right(starts, pc) - 1
        if i < 0:
            continue
        begin, end, owner = ranges[i]
        first_pc = pc - 4 if pairing is not None else pc
        if not begin <= first_pc <= pc < end or (i > 0 and furthest[i - 1] > first_pc):
            continue  # aliases/overlapping owners need separate attribution
        witness = {'caller': owner, 'callee': name, 'pc': pc, 'target': target, 'line': line.strip(),
                   'transferKind': 'rv64_auipc_jalr' if pairing is not None else 'direct'}
        if pairing is not None:
            witness['anchorPc'] = first_pc
        if name.endswith('@plt') and name.removesuffix('@plt') in jump_slots:
            imports[owner].setdefault(name.removesuffix('@plt'), witness)
        elif name in functions and functions[name][0] == target and name != owner:
            edges[owner].setdefault(name, witness)
    return functions, edges, imports


def walk(edges, root):
    parents = {root: None}
    queue = deque([root])
    while queue:
        caller = queue.popleft()
        for callee, witness in edges.get(caller, {}).items():
            if callee not in parents:
                parents[callee] = witness
                queue.append(callee)
    return parents


def path_to(parents, name):
    path = []
    while (edge := parents[name]) is not None:
        path.append(edge)
        name = edge['caller']
    return list(reversed(path))


def scan(job, tools, timeout):
    _, side, image = job
    tool = tools[side]
    ref, content = d.snapshot_content(image['path'])
    require(ref == image, 'Linked ELF snapshot differs')
    elf = d.parse(content, readonly=True)
    require(elf['elfType'] in (2, 3) and elf['machine'] == machine.MACHINES[side],
            'Unexpected linked ELF type or architecture')
    proc = subprocess.run([tool['path'], '-d', '-w', image['path']], check=True,
                          capture_output=True, text=True, timeout=timeout, env={'LC_ALL': 'C'})
    require(len(proc.stdout) <= 32 * 1024 * 1024, 'Disassembly exceeds report budget')
    result = named_graph(proc.stdout, elf, content.raw)
    d.verify_snapshots([image, tool])
    return result


def inspect_side(graphs, link, function, roots):
    program = graphs[d.identity(link['program'])]
    library = graphs[d.identity(link['library'])] if link.get('library') else None
    funcs, edges, imports = program
    main = walk(edges, 'main') if 'main' in funcs else {}
    result = {'entrySymbol': 'main', 'executablePath': None,
              'sharedImportHints': [], 'registeredRootPaths': {},
              'coverageClaimed': False, 'runtimeBindingVerified': False}
    if function in main:
        result['executablePath'] = path_to(main, function)
    if library:
        lib_funcs, lib_edges, lib_imports = library
        # For prioritization only: multiple named PLT edges can stay in this
        # same captured image, subject to later loader binding confirmation.
        hinted_edges = {key: dict(value) for key, value in lib_edges.items()}
        for owner, hints in lib_imports.items():
            for name, edge in hints.items():
                if name in lib_funcs:
                    hinted_edges.setdefault(owner, {}).setdefault(name, dict(edge, binding='plt_hint'))
        for caller in main:
            for imported, edge in imports.get(caller, {}).items():
                if imported not in lib_funcs:
                    continue
                within = walk(hinted_edges, imported)
                if function in within:
                    result['sharedImportHints'].append({
                        'testPath': path_to(main, caller), 'pltTransfer': edge,
                        'libraryPath': path_to(within, function),
                    })
    g_funcs, g_edges, _ = library or program
    for root in roots:
        if root in g_funcs:
            reached = walk(g_edges, root)
            if function in reached:
                result['registeredRootPaths'][root] = path_to(reached, function)
    result['status'] = ('named_test_path_observed' if result['executablePath'] is not None
                        else 'registered_root_path_observed' if result['registeredRootPaths']
                        else 'shared_binding_requires_review' if result['sharedImportHints']
                        else 'no_named_path_observed')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('queue', 'qualification', 'dependency-evidence', 'shared-batch', 'static-batch', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--timeout-seconds', type=int, default=90)
    parser.add_argument('--source-objdump', default='riscv64-linux-gnu-objdump')
    parser.add_argument('--target-objdump', default='objdump')
    args = parser.parse_args()
    try:
        require(1 <= args.jobs <= 16 and args.timeout_seconds > 0, 'Invalid parallelism or timeout')
        queue_ref, queue = screening.load(args.queue)
        qual_ref, qual = screening.load(args.qualification, 'qualificationIdentity')
        dep_ref, dependency = screening.load(args.dependency_evidence)
        inv_ref, inventory = screening.load(qual['inventory']['path'], 'inventoryIdentity')
        require(queue['qualificationIdentity'] == qual['qualificationIdentity']
                and inv_ref == qual['inventory'] == dependency['inventory'],
                'Queue, qualification and dependency evidence differ')
        pending = {x['subjectIdentity']: x for x in qual['candidates']
                   if x['status'] == 'applicability_inconclusive'}
        inventory_rows = screening.index(inventory['subjects'], 'subjectIdentity')
        batches = {'shared': machine.batch_index(args.shared_batch, machine.shared.SCHEMA),
                   'static': machine.batch_index(args.static_batch, machine.static.SCHEMA)}
        require(all(info[1]['settings']['roster'] == inventory['roster'] for info in batches.values()),
                'Batch roster differs from the qualification inventory')
        tools = {}
        for side in SIDES:
            path = shutil.which(getattr(args, side + '_objdump'))
            require(path is not None, 'Missing disassembler for ' + side)
            tools[side] = d.snapshot(path)
        links, jobs, records, seen = {}, {}, [], set()
        candidate_refs = {}
        refs = [queue_ref, qual_ref, dep_ref, inv_ref, *tools.values(), *(x[0] for x in batches.values())]

        @lru_cache(maxsize=None)
        def findings(path):
            report = d.read(path)
            return {x['physicalEditBinding']['instanceBindingIdentity']: x['fragment']
                    for x in report['findings'] if x.get('physicalEditBinding')}

        for lane, groups in queue['batches'].items():
            for group in groups:
                route = group['route']
                _, batch, contexts, translations = batches[route]
                for item in group['instances']:
                    sid = item['subjectIdentity']
                    old, subject = pending[sid], inventory_rows[sid]
                    context = item['contextIdentity']
                    require(sid not in seen and old['route'] == route
                            and old['contextIdentity'] == context and old['fragmentId'] == item['fragmentId'],
                            'Duplicate or mismatched queued candidate')
                    seen.add(sid)
                    fragment_ref = subject['evidence']['report']
                    for ref in (fragment_ref, *(subject['evidence'][side] for side in SIDES)):
                        if ref['path'] not in candidate_refs:
                            d.verify_snapshot(ref)
                            candidate_refs[ref['path']] = ref
                        require(candidate_refs[ref['path']] == ref, 'Conflicting candidate artifact')
                    fragment = findings(fragment_ref['path'])[subject['instanceBindingIdentity']]
                    function = group['function']
                    require(fragment['id'] == old['fragmentId'] and fragment['enclosingFunction'] == function,
                            'Queued function differs from the captured finding')
                    link_key = (route, context)
                    entry = group['testEntry']
                    row = contexts[context]
                    expected_entry = batch['settings']['testEntry'] if route == 'shared' else row['testEntry']
                    require(entry == expected_entry, 'Test entry differs from the batch')
                    if link_key not in links:
                        try:
                            if route == 'shared':
                                translation = translations[context]
                                built, used = machine.shared_pair(batch, row, translation, old,
                                                                  translation['originalRun'])
                            else:
                                machine.same_instance(row['instances'], old)
                                built = row['builds']
                                require(row['L0']['status'] == 'verified'
                                        and row['L0']['evidenceIdentity'] == d.identity(built),
                                        'Static L0 rebuild receipt differs')
                                used = []
                            links[link_key] = {}
                            for side in SIDES:
                                require(built[side]['input']['digest'] == subject['evidence'][side]['digest'],
                                        'Linked build input differs from the candidate input')
                                link = {'input': built[side]['input'],
                                        'program': built[side]['program' if route == 'shared' else 'executable']}
                                if route == 'shared':
                                    link['library'] = built[side]['library']
                                links[link_key][side] = link
                                for key_name in ('program', 'library'):
                                    if key_name not in link:
                                        continue
                                    image = link[key_name]
                                    key = d.identity(image)
                                    require(key not in jobs or jobs[key][1] == side,
                                            'Linked image used for opposite architectures')
                                    jobs[key] = (key, side, image)
                            refs.extend(used)
                        except (KeyError, OSError, TypeError, ValueError) as exc:
                            links[link_key] = {'failure': str(exc)}
                    if 'failure' not in links[link_key]:
                        require(all(links[link_key][side]['input']['digest'] == subject['evidence'][side]['digest']
                                    for side in SIDES), 'Candidate input differs within build context')
                    records.append({'subjectIdentity': sid, 'route': route, 'contextIdentity': context,
                                    'fragmentId': old['fragmentId'], 'function': function,
                                    'testEntry': entry, 'lane': lane, 'qualificationStatus': old['status']})
        require(seen == pending.keys(), 'Queue does not cover the frozen pending subjects')
        graphs, failures = {}, {}

        def collect(job):
            try:
                return job[0], scan(job, tools, args.timeout_seconds), None
            except (OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
                return job[0], None, str(exc)

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for key, graph, failure in pool.map(collect, jobs.values()):
                if failure is None:
                    graphs[key] = graph
                else:
                    failures[key] = failure

        evaluated_paths = {}
        for record in records:
            pair = links[record['route'], record['contextIdentity']]
            if 'failure' in pair:
                record.update(status='linked_evidence_unavailable', failure=pair['failure'])
                continue
            sides = {}
            for side, link in pair.items():
                missing = [failures[d.identity(link[k])] for k in ('program', 'library')
                           if k in link and d.identity(link[k]) in failures]
                if missing:
                    sides[side] = {'status': 'linked_evidence_unavailable', 'failure': missing}
                    continue
                key = d.identity({'link': link, 'function': record['function']})
                if key not in evaluated_paths:
                    evaluated_paths[key] = inspect_side(graphs, link, record['function'], dependency['contractRoots'])
                sides[side] = evaluated_paths[key]
            record.update(sides=sides, artifacts=pair, status='paired_path_screened')
        summary = {
            'candidates': len(records), 'contextCount': len(links), 'distinctLinkedImages': len(jobs),
            'imagesScanned': len(graphs), 'imageScanFailures': len(failures),
            'recordStatusCounts': dict(Counter(row['status'] for row in records)),
            'sideStatusCounts': {side: dict(Counter(
                row['sides'][side]['status'] for row in records if 'sides' in row)) for side in SIDES},
        }
        d.verify_snapshots([*refs, *candidate_refs.values(),
                            *(job[2] for key, job in jobs.items() if key in graphs)])
        result = d.seal({'schemaVersion': 'riscv2x86.l3-batch-entry-evidence.v1',
                         'inputs': [queue_ref, qual_ref, dep_ref, inv_ref],
                         'batchReports': {route: info[0] for route, info in batches.items()},
                         'tools': tools, 'images': {key: {'side': job[1], 'image': job[2],
                                                         'failure': failures.get(key)}
                                                   for key, job in jobs.items()},
                         'qualificationModified': False, 'observationExecuted': False,
                         'summary': summary, 'candidates': records}, 'batchEntryEvidenceIdentity')
        screening.audit.write(args.output, result)
        print(json.dumps(summary))
        print(args.output.resolve())
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'L3 batch entry collection error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
