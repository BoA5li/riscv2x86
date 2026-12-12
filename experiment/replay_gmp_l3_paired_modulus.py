#!/usr/bin/env python3
"""Replay the paired ordinary modulus review and inventory remaining callers."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import review_gmp_l3_remaining_paths as paths

d, audit, scope, require = paths.d, paths.audit, paths.scope, paths.require
SIDES = paths.SIDES
CHAIN = ['main', '__gmpz_powm', '__gmpn_powm', 'mpn_2powm', '__gmpn_mod_1']
HELPERS = {'mpn_mod_1_norm', 'mpn_mod_1_unnorm'}
PHASE314 = 'riscv2x86.gmp-remaining-path-evidence.v1'


def matches(sides, subject, *, shared):
    pair = [side['subjects'][subject] for side in sides.values()]
    if len(pair) != 2 or pair[0]['function'] not in HELPERS or pair[0]['function'] != pair[1]['function']:
        return False
    for row in pair:
        route = row['paths'].get('__gmpz_powm')
        if (not row['localCallInArchivedInput'] or row['searchedSymbol'] != CHAIN[-1]
                or not route or route['scope'] != 'ordinary' or route['entryPath'] is None
                or any(item['scope'] == 'secure' for item in row['paths'].values())):
            return False
        edges = route['entryPath'] + route['functionPath']
        if ([edge['caller'] for edge in edges] != CHAIN[:-1]
                or [edge['callee'].removesuffix('@plt') for edge in edges] != CHAIN[1:]):
            return False
        if shared and not (edges[0]['callee'].endswith('@plt') and all(
                not edge['callee'].endswith('@plt') or edge.get('binding') == 'recorded_symbol_provider'
                for edge in edges)):
            return False
    return True


def verify_shared_side(side, subjects):
    artifacts = side['artifacts']
    execution_ref, stderr_ref = side['bindingProbe']['records']
    execution = paths.machine.read_ref(execution_ref)
    require(side['bindingProbe']['status'] == 'binding_records_collected'
            and execution['returnCode'] == side['bindingProbe']['returnCode']
            and execution['failureReason'] is None, 'Captured binding probe did not finish')
    log_ref, log = d.snapshot_content(stderr_ref['path'])
    require(log_ref == stderr_ref, 'Captured binding log differs')
    receipts = paths.binds(log.raw.decode('utf-8', errors='replace'), artifacts, execution['directory'])
    source = paths.local.checked_text(artifacts['input'])
    d.verify_snapshots([*artifacts.values(), execution_ref, stderr_ref])
    for subject in subjects:
        facts = side['subjects'][subject]
        witness = facts['paths']['__gmpz_powm']
        require(re.search(r'\b' + re.escape(facts['function']) + r'\s*\(',
                          paths.local.body(source, CHAIN[-1]) or ''), 'Archived local call differs')
        for edge in witness['entryPath'] + witness['functionPath']:
            if edge['callee'].endswith('@plt'):
                require((edge['importer'], edge['provider'], edge['callee'].removesuffix('@plt')) in receipts,
                        'Reviewed provider binding is missing')


def replay(prior, evidence):
    original = scope.screen.index(prior['candidates'], 'subjectIdentity')
    context_by_subject = {}
    for ctx in evidence['contexts']:
        for subject in ctx['subjects']:
            require(subject in original and subject not in context_by_subject, 'Unexpected or duplicate subject')
            old = original[subject]
            require(all(old[k] == ctx[k] for k in ('route', 'contextIdentity')), 'Context differs')
            context_by_subject[subject] = ctx
    pending = {sid for sid, row in original.items() if row['status'] == 'applicability_inconclusive'}
    require(pending <= context_by_subject.keys(), 'Missing pending evidence')
    anchors = {}
    for ctx in evidence['contexts']:
        if ctx['route'] != 'static' or ctx['sides'] is None:
            continue
        for sid in ctx['subjects']:
            row = original[sid]
            review = row.get('localPathScopeReview', {})
            if (row['status'] == 'not_applicable'
                    and row['reason'] == 'reviewed_local_callee_of_paired_functional_test_scope'
                    and review.get('testEntry') == 't-powm'
                    and review.get('sides') == {s: ctx['sides'][s]['subjects'][sid] for s in SIDES}
                    and matches(ctx['sides'], sid, shared=False)):
                anchors[ctx['sides']['source']['subjects'][sid]['function']] = sid
    reviewed = {}
    for ctx in evidence['contexts']:
        if ctx['route'] != 'shared' or ctx['sides'] is None:
            continue
        selected = [sid for sid in ctx['subjects'] if sid in pending
                    and original[sid]['reason'] == 'intent_declaration_missing'
                    and not original[sid].get('requiredDimensions')
                    and not original[sid].get('eligibleDimensions')
                    and ctx['sides']['source']['subjects'][sid]['function'] in anchors
                    and matches(ctx['sides'], sid, shared=True)]
        if not selected:
            continue
        for side in SIDES:
            verify_shared_side(ctx['sides'][side], selected)
        for sid in selected:
            function = ctx['sides']['source']['subjects'][sid]['function']
            reviewed[sid] = dict(original[sid], status='not_applicable', reviewComplete=True,
                reason='reviewed_loader_bound_paired_functional_test_scope', pendingDimensions=[],
                localPathScopeReview={'testEntry': 't-powm', 'anchorSubject': anchors[function],
                    'boundScope': 'reviewed_ordinary_test_path_only',
                    'sides': {s: ctx['sides'][s]['subjects'][sid] for s in SIDES}})
    return [reviewed.get(sid, row) for sid, row in original.items()], reviewed, context_by_subject


def incoming(graph, wanted):
    _, direct, imports = graph
    return {'direct': [successors[wanted] for successors in direct.values() if wanted in successors],
            'plt_references': [successors[wanted] for successors in imports.values() if wanted in successors]}


def queue_remaining(rows, contexts, tools, jobs):
    groups = {}
    for row in rows:
        if row['status'] != 'applicability_inconclusive':
            continue
        sid = row['subjectIdentity']
        ctx = contexts[sid]
        facts = ctx['sides']['source']['subjects'][sid]
        key = (row['route'], row['contextIdentity'], facts['function'])
        group = groups.setdefault(key, {'subjects': [], 'context': ctx, 'sample': sid})
        group['subjects'].append(sid)

    def collect(item):
        route, context_id, function = item[0]
        info = item[1]
        ctx = info['context']
        sides = {}
        for side in SIDES:
            record = ctx['sides'][side]
            wanted = record['subjects'][info['sample']]['searchedSymbol']
            refs = record['artifacts']
            # Only the library is rescanned. The original paired program remains in the prior evidence.
            image = refs.get('library', refs['program'])
            # Per-context inputs are scanned once and reused across all function groups.
            scan, error = graphs[(side, d.identity(image))]
            sides[side] = {'searchedSymbol': wanted, 'image': image, 'failure': error,
                           'incoming': incoming(scan, wanted) if scan is not None else None}
        return {'route': route, 'contextIdentity': context_id, 'function': function,
                'subjects': info['subjects'], 'sides': sides}

    images = {}
    for group in groups.values():
        for side in SIDES:
            refs = group['context']['sides'][side]['artifacts']
            image = refs.get('library', refs['program'])
            images[(side, d.identity(image))] = image

    def scan(item):
        (side, identity), image = item
        try:
            return paths.linked.scan((identity, side, image), tools, 90), None
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return None, str(exc)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        graphs = dict(zip(images, pool.map(scan, images.items())))
    return [collect(item) for item in groups.items()], len(images), sum(v[0] is None for v in graphs.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qualification', 'path-evidence', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    try:
        require(1 <= args.jobs <= 16, 'Invalid number of workers')
        qref, prior = audit.frozen_input(args.qualification, audit.RESULT, 'qualificationIdentity')
        eref, evidence = audit.frozen_input(args.path_evidence, PHASE314, 'remainingPathEvidenceIdentity')
        require(prior['remainingPathEvidence'] == eref
                and all(doc['observationExecuted'] is False for doc in (prior, evidence)),
                'Path evidence is outside the baseline review')
        rows, reviewed, contexts = replay(prior, evidence)
        tools = {}
        for side, name in zip(SIDES, ('riscv64-linux-gnu-objdump', 'objdump')):
            tool = shutil.which(name)
            require(tool is not None, 'Missing disassembler ' + name)
            tools[side] = d.snapshot(tool)
        groups, image_count, failures = queue_remaining(rows, contexts, tools, args.jobs)
        routes = {route: dict(Counter(row['status'] for row in rows if row['route'] == route))
                  for route in sorted({row['route'] for row in rows})}
        refs = [qref, eref, *tools.values()]
        d.verify_snapshots(refs)
        result = d.seal(dict({k: v for k, v in prior.items() if k != 'qualificationIdentity'},
            candidates=rows, statusCountsByRoute=routes,
            reasonCounts=dict(Counter(row['reason'] for row in rows)),
            pairedModulusReviewEvidence=eref, pairedModulusReviewPrior=qref), 'qualificationIdentity')
        audit.write(args.output / 'qualification.json', result)
        summary = {'newlyNotApplicable': len(reviewed), 'byRoute': routes,
                   'pendingGroups': len(groups), 'linkedImagesScanned': image_count,
                   'imageScanFailures': failures, 'observationExecuted': False}
        audit.write(args.output / 'remaining-caller-evidence.json', d.seal({
            'schemaVersion': 'riscv2x86.l3-remaining-caller-evidence.v1',
            'qualificationIdentity': result['qualificationIdentity'],
            'inputs': refs, 'groups': groups, 'summary': summary,
        }, 'remainingCallerEvidenceIdentity'))
        print(json.dumps(summary))
        return 0
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'GMP paired modulus review error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
