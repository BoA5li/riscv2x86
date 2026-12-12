#!/usr/bin/env python3
"""Review the retained static scope and batch shared GMP symbol-binding diagnostics."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from types import SimpleNamespace

import collect_l3_batch_entry_evidence as linked
import replay_gmp_l3_local_path_review as local

d, audit, scope = local.d, local.audit, local.scope
machine = linked.machine
require = linked.require
SIDES = local.SIDES
ORDINARY = {'__gmpz_powm', '__gmpz_mod'}
SECURE = {'__gmpz_powm_sec', '__gmpn_sec_powm', '__gmpn_sec_div_qr',
          '__gmpn_sec_div_r', '__gmpn_sec_invert'}
LOCAL_PARENT = {name: '__gmpn_mod_1' for name in ('mpn_mod_1_norm', 'mpn_mod_1_unnorm')}
LOCAL_PARENT.update({name: '__gmpn_div_qr_2' for name in ('invert_4by2', 'mpn_div_qr_2n_pi2')})
BINDING = re.compile(r"binding file (.+?) \[0\] to (.+?) \[0\]:[^\n]*?symbol [`']([^'\n]+)'")


def binds(log, artifacts, directory):
    names = {a['resolvedPath']: role for role, a in artifacts.items() if role != 'input'}
    result = set()
    for owner, provider, symbol in BINDING.findall(log):
        origin = names.get(str((Path(directory) / owner).resolve())) if '/' in owner else None
        target = names.get(str((Path(directory) / provider).resolve())) if '/' in provider else None
        if origin and target:
            result.add((origin, target, symbol))
    return result


def bound_graph(graphs, receipts):
    graph = {}
    for role, (_, edges, imports) in graphs.items():
        for caller, successors in edges.items():
            for callee, edge in successors.items():
                graph.setdefault((role, caller), {})[role, callee] = edge
        callee_role = 'library'
        if callee_role not in graphs:
            continue
        functions = graphs[callee_role][0]
        for caller, successors in imports.items():
            for callee, edge in successors.items():
                if callee in functions and (role, callee_role, callee) in receipts:
                    graph.setdefault((role, caller), {})[callee_role, callee] = dict(
                        edge, binding='recorded_symbol_provider', importer=role, provider=callee_role)
    return graph


def graph_path_parents(graph, root):
    parents = {root: None}
    todo = [root]
    for owner in todo:
        for child, edge in graph.get(owner, {}).items():
            if child not in parents:
                parents[child] = (owner, edge)
                todo.append(child)
    return parents


def path(parents, end):
    edges = []
    while parents[end] is not None:
        end, edge = parents[end]
        edges.append(edge)
    return edges[::-1]


def classify_paths(graph, functions, route, sought):
    owner = 'library' if route == 'shared' else 'program'
    end = (owner, sought)
    result = {}
    main = graph_path_parents(graph, ('program', 'main'))
    ordinary_graph = {
        caller: {callee: edge for callee, edge in successors.items() if callee[1] not in SECURE}
        for caller, successors in graph.items() if caller[1] not in SECURE
    }
    ordinary_main = graph_path_parents(ordinary_graph, ('program', 'main'))
    for api in sorted(ORDINARY | SECURE):
        root = (owner, api)
        if api not in functions:
            continue
        ordinary = api in ORDINARY
        suffix = graph_path_parents(ordinary_graph if ordinary else graph, root)
        prefix = ordinary_main if ordinary else main
        if end in suffix:
            result[api] = {'scope': 'ordinary' if ordinary else 'secure',
                           'entryPath': path(prefix, root) if root in prefix else None,
                           'functionPath': path(suffix, end)}
    return result


def probe(args, output, side, item, artifacts, spec):
    require(not any(item['environment'].get(name) for name in (
        'LD_DEBUG', 'LD_DEBUG_OUTPUT', 'LD_BIND_NOW', 'LD_PRELOAD', 'LD_AUDIT', 'QEMU_SET_ENV',
        'QEMU_UNSET_ENV')), 'Unexpected diagnostic or loader environment in captured case')
    if side == 'source':
        argv = [*item['arguments'][:3], '-E', 'LD_DEBUG=bindings', *item['arguments'][3:]]
        env = item['environment']
    else:
        argv = item['arguments']
        env = {**item['environment'], 'LD_DEBUG': 'bindings'}
    code, failure = machine.project.command(argv, item['directory'], env, output,
                                             min(spec['timeoutSeconds'], args.timeout))
    log = output / 'stderr.log'
    refs = [d.snapshot(output / 'execution.json'), d.snapshot(log)]
    ok = failure is None and code in spec['cases'][0]['expectedExitCodes']
    receipts = binds(log.read_text(errors='replace'), artifacts, item['directory']) if ok else set()
    return receipts, {'status': 'binding_records_collected' if receipts else 'no_bound_records',
                      'returnCode': code, 'failureReason': failure, 'records': refs,
                      'bindingCount': len(receipts)}


def context_result(args, job, tools, shared, static):
    route, context_id, records = job
    rep = records[0]
    artifacts = rep['artifacts']
    require(all(row['artifacts'] == artifacts and row['testEntry'] == rep['testEntry']
                for row in records), 'Conflicting context artifacts')
    if route == 'shared' and args.probe_shared:
        _, batch, contexts, translations = shared
        context, translation = contexts[context_id], translations[context_id]
        # Reuse the captured-project verifier before running the diagnostic case.
        item = dict(rep, occurrenceIdentity=rep['qualification']['occurrenceIdentity'])
        builds, build_refs = machine.shared_pair(batch, context, translation, item, translation['originalRun'])
        checkpoint = machine.read_ref(context['checkpoint'])
        spec_ref = d.snapshot(Path(checkpoint['formal']['path']).parent / 'project.json')
        spec = machine.read_ref(spec_ref)
        machine.checked(spec, 'projectEvaluationIdentity')
        d.verify_snapshots([*build_refs, spec_ref, spec['qemu'], spec['sourceLoader'], spec['targetLoader']])
        for side in SIDES:
            require(all(builds[side][key] == artifacts[side][key] for key in ('program', 'library', 'input')),
                    'Probe artifacts differ from the captured build')
        prog = [SimpleNamespace(artifact_path=artifacts[s]['program']['path']) for s in SIDES]
        _, recipe = machine.project.observation_recipe(spec, *prog, case_indices=[0])
        recipes = [item for item in recipe if item['path'].startswith('case-')]
        require(len(recipes) == 2, 'Expected exactly one paired probe case')
    elif route == 'static':
        context = static[context_id]
        require(context['testEntry'] == rep['testEntry'] and context['L0']['status'] == 'verified'
                and context['L0']['evidenceIdentity'] == d.identity(context['builds']),
                'Static context differs')
        for side in SIDES:
            require(context['builds'][side]['executable'] == artifacts[side]['program']
                    and context['builds'][side]['input'] == artifacts[side]['input'], 'Static build artifacts differ')
        scope.confirm_source(context['qualification'], {
            'testEntry': 't-powm', 'testSource': 'tests/mpz/t-powm.c',
            'requiredSourceMarkers': ['mpz_powm', 'mpz_powm_sec'], 'excludedSourceMarkers': [],
        })

    sides = {}
    for i, side in enumerate(SIDES):
        images = {role: ref for role, ref in artifacts[side].items() if role != 'input'}
        graphs = {role: linked.scan((d.identity(ref), side, ref), tools, args.timeout)
                  for role, ref in images.items()}
        receipts, binding = set(), {'status': 'not_requested'}
        if route == 'shared' and args.probe_shared:
            folder = args.artifacts / (context_id.split(':')[-1] + '-' + side)
            receipts, binding = probe(args, folder, side, recipes[i], artifacts[side], spec)
        graph = bound_graph(graphs, receipts)
        image_role = 'library' if route == 'shared' else 'program'
        functions = graphs[image_role][0]
        text = local.checked_text(artifacts[side]['input']) if any(
            row['function'] in LOCAL_PARENT for row in records) else ''
        decisions = {}
        for row in records:
            function = row['function']
            parent = LOCAL_PARENT.get(function)
            parent_body = local.body(text, parent) if parent else None
            local_call = bool(parent_body and re.search(r'\b' + re.escape(function) + r'\s*\(', parent_body))
            sought = parent if local_call else function
            decisions[row['subjectIdentity']] = {'function': function, 'searchedSymbol': sought,
                'localCallInArchivedInput': local_call,
                'paths': classify_paths(graph, functions, route, sought)}
        d.verify_snapshots(artifacts[side].values())
        sides[side] = {'artifacts': artifacts[side], 'bindingProbe': binding, 'subjects': decisions}
    return sides


def ordinary_static(result, subject):
    pair = [result[side]['subjects'][subject] for side in SIDES]
    return all(row['localCallInArchivedInput'] for row in pair) and bool(
        set.intersection(*[{api for api, evidence in row['paths'].items()
                             if evidence['scope'] == 'ordinary' and evidence['entryPath'] is not None}
                            for row in pair])) and not any(
        evidence['scope'] == 'secure' for row in pair for evidence in row['paths'].values())


def reviewed_shared_powm(result, subject, ordinary_review):
    if not ordinary_review:
        return False
    for side in SIDES:
        row = result[side]['subjects'][subject]
        paths = row['paths']
        ordinary = paths.get('__gmpz_powm')
        if (row['function'] != '__gmpn_dcpi1_div_qr' or not ordinary
                or any(item['scope'] == 'secure' for item in paths.values())):
            return False
        entry = ordinary['entryPath'] or []
        chain = ordinary['functionPath']
        if (len(entry) != 1 or entry[0]['caller'] != 'main'
                or entry[0]['callee'] != '__gmpz_powm@plt'
                or entry[0].get('binding') != 'recorded_symbol_provider'
                or [edge['callee'].removesuffix('@plt') for edge in chain] != ordinary_review['path'][1:]):
            return False
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qualification', 'root-path-evidence', 'output', 'artifacts'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--probe-shared', action='store_true')
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--timeout', type=int, default=90)
    args = parser.parse_args()
    try:
        require(1 <= args.jobs <= 16 and 1 <= args.timeout <= 600, 'Invalid worker or timeout setting')
        qref, prior = audit.frozen_input(args.qualification, audit.RESULT, 'qualificationIdentity')
        rref, root = audit.frozen_input(args.root_path_evidence, local.ROOT_SCHEMA, 'rootPathEvidenceIdentity')
        require(rref == prior['localPathScopeEvidence']['rootPaths']
                and root['inputs'][1] == prior['localPathScopeEvidence']['prior']
                and prior['observationExecuted'] is False, 'Phase313 evidence lineage differs')
        eref = root['inputs'][3]
        actual, entries = audit.frozen_input(eref['path'], 'riscv2x86.l3-batch-entry-evidence.v1',
                                            'batchEntryEvidenceIdentity')
        require(eref == actual, 'Entry evidence changed')
        original = scope.screen.index(prior['candidates'], 'subjectIdentity')
        ordinary_review = next((r['testEntryScopeReview'] for r in original.values()
            if r['route'] == 'static' and r['status'] == 'not_applicable'
            and r['reason'] == 'reviewed_paired_functional_test_scope'
            and r.get('testEntryScopeReview', {}).get('testEntry') == 't-powm'
            and r['testEntryScopeReview'].get('path') == [
                '__gmpz_powm', '__gmpn_tdiv_qr', '__gmpn_dcpi1_div_qr']
            and set(r['testEntryScopeReview'].get('notRequired', ())) == audit.SUPPORTED), None)
        pending = {sid for sid, row in original.items() if row['status'] == 'applicability_inconclusive'}
        by_context = {}
        for row in entries['candidates']:
            sid = row['subjectIdentity']
            if sid not in pending:
                continue
            old = original[sid]
            require(all(old[k] == row[k] for k in local.SUBJECT_KEYS), 'Pending candidate differs')
            by_context.setdefault((row['route'], row['contextIdentity']), []).append(dict(row, qualification=old))
        require({row['subjectIdentity'] for rows in by_context.values() for row in rows} == pending,
                'Retained entry evidence does not cover the pending set')
        pinned = entries['batchReports']
        sref, static = audit.frozen_input(pinned['static']['path'], scope.static.SCHEMA, 'batchResultIdentity')
        shared = machine.batch_index(pinned['shared']['path'], machine.shared.SCHEMA) if args.probe_shared else None
        require(sref == pinned['static'] and (not shared or shared[0] == pinned['shared']), 'Batch input differs')
        tools = {}
        for side, name in zip(SIDES, ('riscv64-linux-gnu-objdump', 'objdump')):
            tool = shutil.which(name)
            require(tool is not None, 'Missing ' + name)
            tools[side] = d.snapshot(tool)
        args.artifacts.mkdir()
        contexts = scope.screen.index(static['contexts'], 'contextIdentity')
        jobs = [(route, context, rows) for (route, context), rows in sorted(by_context.items())]

        def collect(job):
            try:
                return context_result(args, job, tools, shared, contexts), None
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
                return None, str(exc)

        result, updated = [], {}
        with ThreadPoolExecutor(max_workers=args.jobs) as workers:
            for (route, context, rows), (sides, failure) in zip(jobs, workers.map(collect, jobs)):
                subjects = [row['subjectIdentity'] for row in rows]
                result.append({'route': route, 'contextIdentity': context, 'subjects': subjects,
                               'sides': sides, 'failure': failure})
                if sides is not None and rows[0]['testEntry'] == 't-powm':
                    for sid in subjects:
                        old = original[sid]
                        proven = (ordinary_static(sides, sid) if route == 'static' else
                                  reviewed_shared_powm(sides, sid, ordinary_review))
                        if (old['reason'] == 'intent_declaration_missing' and not old.get('requiredDimensions')
                                and not old.get('eligibleDimensions') and proven):
                            reason = ('reviewed_local_callee_of_paired_functional_test_scope' if route == 'static'
                                      else 'reviewed_loader_bound_paired_functional_test_scope')
                            updated[sid] = dict(old, status='not_applicable',
                                reason=reason,
                                reviewComplete=True, pendingDimensions=[],
                                localPathScopeReview={'testEntry': 't-powm',
                                    'boundScope': 'reviewed_ordinary_test_path_only',
                                    'sides': {s: sides[s]['subjects'][sid] for s in SIDES}})
        refs = [qref, rref, eref, sref, *tools.values()]
        if shared:
            refs.append(shared[0])
        d.verify_snapshots(refs)
        probe_count = sum(
            (args.artifacts / (job[1].split(':')[-1] + '-' + side) / 'execution.json').is_file()
            for job in jobs if job[0] == 'shared' for side in SIDES
        )
        evidence = d.seal({'schemaVersion': 'riscv2x86.gmp-remaining-path-evidence.v1', 'inputs': refs,
            'contexts': result, 'sharedProbeRequested': args.probe_shared,
            'sharedProbeExecutionCount': probe_count, 'observationExecuted': False,
            'scope': 'qualification_and_loader_binding_only'}, 'remainingPathEvidenceIdentity')
        audit.write(args.output / 'remaining-path-evidence.json', evidence)
        candidates = [updated.get(sid, row) for sid, row in original.items()]
        routes = {route: dict(Counter(r['status'] for r in candidates if r['route'] == route))
                  for route in sorted({r['route'] for r in candidates})}
        body = {k: v for k, v in prior.items() if k != 'qualificationIdentity'}
        audit.write(args.output / 'qualification.json', d.seal(dict(body, candidates=candidates,
            statusCountsByRoute=routes, reasonCounts=dict(Counter(r['reason'] for r in candidates)),
            remainingPathEvidence=d.snapshot(args.output / 'remaining-path-evidence.json')),
            'qualificationIdentity'))
        print(json.dumps({'subjects': len(pending), 'contexts': len(jobs),
                          'failedContexts': sum(r['failure'] is not None for r in result),
                          'newlyNotApplicable': len(updated), 'byRoute': routes,
                          'sharedProbeRequested': args.probe_shared, 'sharedProbeExecutionCount': probe_count,
                          'observationExecuted': False}))
        return 0
    except (OSError, TypeError, ValueError, KeyError) as exc:
        print(f'GMP remaining scope error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
