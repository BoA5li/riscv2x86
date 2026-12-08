#!/usr/bin/env python3
"""Qualify paired GMP archive routes from isolated baseline relinks."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess
import sys

from qualify_gmp_campaign import EVIDENCE_ERRORS, deployment, output_key
from qualify_gmp_instances import checked_receipt
from reconcile_gmp_archive_members import SCHEMA as ORIGINS

from riscv2x86_py import project_build_capture as capture
from riscv2x86_py.native_archive_selection import member_contributions
from riscv2x86_py.native_dependency_evidence import archive_members
from riscv2x86_py.native_dependency_inventory import checked_records
from riscv2x86_py.native_project_evaluation import operation_variant
from riscv2x86_py.project_acquisition import publish_checked
from riscv2x86_py.project_archive_provenance import acquire_chain, replay_chain
from riscv2x86_py.project_native_input import execution_environment

SCHEMA = 'riscv2x86.gmp-static-route-qualification.v1'
BATCH = 'riscv2x86.gmp-static-test-coverage.v1'
VERIFIED = 'static_paired_link_evidence_verified'


def unique(rows, reason):
    if len(rows) != 1:
        raise ValueError(f'{reason}:{len(rows)}')
    return rows[0]


def relink(chain, test_paths, test_name, machine, output):
    tests = {}
    refs = [deployment.snapshot(chain['recordsPath'])]
    if refs[0]['digest'] != chain['recordsDigest']:
        raise ValueError('STATIC_BUILD_RECORDS_CHANGED')
    for path in test_paths:
        refs.append(deployment.snapshot(path))
        record = checked_records(path)
        tests.update((row['actionIdentity'], row) for row in record['actions'])
    entry = unique([a for a in tests.values() if a['kind'] == 'link'
                    and Path((a.get('observedOutput') or {}).get('path', '')).name == test_name
                    and (a['observedOutput'].get('elfHeader') or {}).get('machine') == machine],
                   'STATIC_TEST_LINK_NOT_UNIQUE')
    link = deployment.captured_link(entry)
    archive, content = deployment.snapshot_content(chain['archivePath'])
    if archive['digest'] != chain['archiveDigest']:
        raise ValueError('STATIC_ARCHIVE_CHANGED')
    shared_path = Path(archive['path']).with_suffix('.so').resolve(strict=True)
    replace = {row['argumentIndex']: archive['path'] for row in link['inputs']
               if row['resolvedPath'] == str(shared_path)}
    if not replace:
        raise ValueError('STATIC_TEST_GMP_INPUT_REQUIRED')
    signature = []
    for row in link['inputs']:
        if Path(row['path']).suffix != '.o':
            continue
        action = unique([a for a in tests.values() if a['kind'] == 'compile'
                         and a.get('exitStatusObserved') is True and a.get('observedReturnCode') == 0
                         and a.get('observedCompileInputs')
                         and all((a.get('observedOutput') or {}).get(k) == row[k]
                                 for k in ('resolvedPath', 'digest'))], 'STATIC_TEST_OBJECT_PRODUCER_NOT_UNIQUE')
        observed = action['observedCompileInputs']
        finish = action.get('observedInvocationInterval', {}).get('finish')
        start = entry.get('observedInvocationInterval', {}).get('start')
        if not (type(finish) is int and type(start) is int and finish < start):
            raise ValueError('STATIC_TEST_OBJECT_LINK_ORDER_UNPROVEN')
        ref = deployment.snapshot(observed['sourcePath'])
        if ref['digest'] != observed['sourceDigest']:
            raise ValueError('STATIC_TEST_SOURCE_CHANGED')
        refs.append(ref)
        signature.append(ref['digest'])
    if not signature:
        raise ValueError('STATIC_TEST_C_SOURCE_SIGNATURE_REQUIRED')
    output.mkdir()
    exe, mapfile, log = (output / name for name in ('test-program', 'link.map', 'link.log'))
    argv = deployment._argv(link, exe, replace)
    argv.extend(['-Xlinker', '-Map', '-Xlinker', str(mapfile)])
    # Preserve symbol offsets for the strict archive contribution checker.
    if machine == 243:
        argv.append('-Wl,--no-relax')
    provenance = entry['provenance']
    receipt = Path(provenance['configPath']).parent / 'invocations' / (provenance['invocationId'] + '.start.json')
    environment = execution_environment(capture.read(receipt))
    environment['LC_ALL'] = 'C'
    refs.extend([deployment.snapshot(receipt), archive, link['compiler']])
    refs.extend({k: row[k] for k in ('path', 'resolvedPath', 'digest')} for row in link['inputs'])
    deployment.verify_snapshots(refs)
    with log.open('x') as stream:
        result = subprocess.run(argv, cwd=link['directory'], env=environment,
                                stdout=stream, stderr=subprocess.STDOUT, timeout=120)
    deployment.verify_snapshots(refs)
    if result.returncode:
        raise ValueError(f'STATIC_TEST_RELINK_FAILED:{log}')
    final = deployment.parse(exe.read_bytes(), readonly=True)
    if (final['machine'] != machine or final['elfType'] not in (2, 3)
            or any(name.startswith('libgmp.so') for name in final['needed'])):
        raise ValueError('STATIC_TEST_ELF_OR_GMP_DEPENDENCY_INVALID')
    audit = member_contributions(archive, content.raw, mapfile.read_text(), link['directory'], final)
    functions = defaultdict(set)
    for row in audit['observedMemberSelections']:
        if row['inputSection']['flags'] & 4:
            functions[row['memberHeaderOffset']].update(
                symbol['finalSymbol']['name'] for symbol in row['attributedDefinitions']
                if symbol['finalSymbol']['type'] == 2)
    members = archive_members(content, readonly=True)
    relations = chain['selection']['members']
    if len(members) != len(relations) or any(
            member['digest'] != relation['digest'] or member['name'] != Path(relation['path']).name
            for member, relation in zip(members, relations)):
        raise ValueError('STATIC_ARCHIVE_MEMBER_CHAIN_MISMATCH')
    evidence = {'archiveInventoryIdentity': chain['inventoryIdentity'], 'inputs': refs,
                'testActionIdentity': entry['actionIdentity'], 'command': argv,
                'directory': link['directory'], 'testSourceDigests': signature,
                'executable': deployment.snapshot(exe), 'map': deployment.snapshot(mapfile),
                'log': deployment.snapshot(log), 'contributions': audit}
    return evidence, list(zip(members, relations)), functions


def compile_members(actions, members):
    by_object = defaultdict(list)
    for action in actions:
        obj = action.get('observedOutput')
        if (action['kind'] == 'compile' and obj and action.get('observedCompileInputs')
                and action.get('exitStatusObserved') is True and action.get('observedReturnCode') == 0):
            by_object[output_key(obj)].append(action)
    result = []
    for member, relation in members:
        candidates = by_object[output_key(relation)]
        if len(candidates) != 1:
            continue
        action = candidates[0]
        finish = action.get('observedInvocationInterval', {}).get('finish')
        if type(finish) is int and finish < relation['archiveStartedMonotonicNs']:
            deployment.verify_snapshot({k: action['observedOutput'][k]
                                        for k in ('path', 'resolvedPath', 'digest')})
            result.append((member, action))
    return result


def match_context(row, sources, targets, source_functions, target_functions):
    if row['status'] != 'direct_archive_input_confirmed':
        return {'status': 'staging_operation_capture_required'}
    source = [(member, action) for member, action in sources
              if action['actionIdentity'] == row['compileActionIdentity']]
    if len(source) != 1:
        return {'status': 'static_source_compile_member_not_unique'}
    src, action = source[0]
    if (src['digest'] != row['archiveInput']['digest']
            or output_key(action['observedOutput']) != output_key(row['archiveInput'])):
        return {'status': 'static_source_origin_binding_differs'}
    names = source_functions.get(src['headerOffset'])
    if not names:
        return {'status': 'static_source_code_contribution_unconfirmed'}
    digest = action['observedCompileInputs']['sourceDigest']
    variant = operation_variant(action)
    candidates = [
        (member, target) for member, target in targets
        if target['observedCompileInputs']['sourceDigest'] == digest
        and (variant is None or operation_variant(target) == variant)
        and names.intersection(target_functions.get(member['headerOffset'], ()))
    ]
    if len(candidates) != 1:
        return {'status': 'static_target_code_member_not_unique', 'targetMemberCount': len(candidates)}
    dst, target = candidates[0]
    return {'status': 'static_paired_link_evidence_verified',
            'sourceMember': {'name': src['name'], 'digest': src['digest'], 'offset': src['headerOffset']},
            'targetMember': {'name': dst['name'], 'digest': dst['digest'], 'offset': dst['headerOffset']},
            'targetCompileActionIdentity': target['actionIdentity'],
            'matchedFunctions': sorted(names.intersection(target_functions[dst['headerOffset']]))}


def read_chains(args):
    origins = checked_receipt(args.archive_origins, identity_key='reconciliationIdentity', schema=ORIGINS)
    source = deployment.read(args.archive_chain)
    replay_chain(source)
    if source['inventoryIdentity'] != origins['archiveInventoryIdentity'] or not source['selection']['complete']:
        raise ValueError('STATIC_SOURCE_ORIGIN_CHAIN_MISMATCH')
    target = acquire_chain(args.target_library_records, args.target_archive)
    if not target['selection']['complete']:
        raise ValueError(f"STATIC_TARGET_ARCHIVE_CHAIN_INCOMPLETE:{target['blockers']}")
    return origins, source, target


def qualify(args, origins, source, target, test_name, output):
    output.mkdir()
    src, src_members, src_functions = relink(source, args.source_test_records, test_name, 243, output / 'rv64')
    dst, dst_members, dst_functions = relink(target, args.target_test_records, test_name, 62, output / 'x86-64')
    if src['testSourceDigests'] != dst['testSourceDigests']:
        raise ValueError('STATIC_SOURCE_TARGET_TEST_SIGNATURE_MISMATCH')
    sources = compile_members(checked_records(source['recordsPath'])['actions'], src_members)
    targets = compile_members(checked_records(target['recordsPath'])['actions'], dst_members)
    rows, target_users = [], Counter()
    for row in origins['contexts']:
        result = match_context(row, sources, targets, src_functions, dst_functions)
        if result['status'] == 'static_paired_link_evidence_verified':
            target_users[result['targetMember']['offset']] += 1
        rows.append(dict(result, contextIdentity=row['contextIdentity'], occurrenceIdentities=row['occurrenceIdentities']))
    counts = Counter()
    for row in rows:
        if (row['status'] == 'static_paired_link_evidence_verified'
                and target_users[row['targetMember']['offset']] != 1):
            row['status'] = 'static_target_member_has_multiple_source_contexts'
        counts[row['status']] += len(row['occurrenceIdentities'])
    for side in (src, dst):
        deployment.verify_snapshots([*side['inputs'], side['executable'], side['map'], side['log']])
    return deployment.seal({
        'schemaVersion': SCHEMA, 'archiveOriginIdentity': origins['reconciliationIdentity'],
        'testName': test_name,
        'source': src, 'target': dst, 'contexts': rows, 'contextCount': len(rows),
        'occurrenceCount': sum(counts.values()), 'occurrenceStatusCounts': dict(counts),
        'staticEvaluationAdapterImplemented': False, 'semanticApproval': False,
    }, 'qualificationIdentity')


def coverage(origins, source, target, previous, current):
    roster = {row['contextIdentity']: tuple(row['occurrenceIdentities']) for row in origins['contexts']}
    verified_by = defaultdict(list)
    prior_contexts = set()
    reports = [(True, ref, report) for ref, report in previous]
    reports.extend((False, ref, report) for ref, report in current)
    for is_prior, ref, report in reports:
        expected = (origins['reconciliationIdentity'], source['inventoryIdentity'], target['inventoryIdentity'])
        actual = (report['archiveOriginIdentity'], report['source']['archiveInventoryIdentity'],
                  report['target']['archiveInventoryIdentity'])
        rows = report['contexts']
        if (actual != expected or len(rows) != len(roster)
                or {r['contextIdentity']: tuple(r['occurrenceIdentities']) for r in rows} != roster):
            raise ValueError('STATIC_TEST_COVERAGE_ROSTER_OR_ARCHIVES_MISMATCH')
        for row in rows:
            key = row['contextIdentity']
            if row['status'] == VERIFIED:
                verified_by[key].append(ref)
                if is_prior:
                    prior_contexts.add(key)
    rows = [{'contextIdentity': key, 'occurrenceIdentities': list(ids),
             'verifiedQualifications': verified_by[key]} for key, ids in roster.items()]
    return {
        'contexts': rows, 'occurrenceCount': sum(map(len, roster.values())),
        'verifiedOccurrenceCount': sum(len(roster[key]) for key, refs in verified_by.items() if refs),
        'newlyVerifiedOccurrenceCount': sum(len(roster[key]) for key, refs in verified_by.items()
                                           if refs and key not in prior_contexts),
    }


def save_qualification(path, report):
    publish_checked(path, report, lambda result: checked_receipt(
        result, identity_key='qualificationIdentity', schema=SCHEMA))
    return deployment.snapshot(path), report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('archive-chain', 'archive-origins', 'target-archive', 'target-library-records', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('source-test-records', 'target-test-records'):
        parser.add_argument('--' + name, type=Path, action='append', required=True)
    parser.add_argument('--test-name', action='append', help='Repeat to check several paired test links')
    parser.add_argument('--prior-qualification', type=Path, action='append', default=[],
                        help='Include existing compatible per-test reports in coverage accounting')
    args = parser.parse_args()
    try:
        names = list(dict.fromkeys(args.test_name or ['t-powm']))
        if any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+-]*', name) for name in names):
            raise ValueError('STATIC_TEST_NAME_INVALID')
        origins, source, target = read_chains(args)
        if len(names) == 1 and not args.prior_qualification:
            report = qualify(args, origins, source, target, names[0], args.output)
            path = args.output / 'qualification.json'
            save_qualification(path, report)
            print(json.dumps({k: v for k, v in report.items() if k.endswith(('Count', 'Counts'))}))
            print(path)
            return 0

        previous = []
        for path in args.prior_qualification:
            ref = deployment.snapshot(path)
            report = checked_receipt(path, identity_key='qualificationIdentity', schema=SCHEMA)
            for side in ('source', 'target'):
                data = report[side]
                deployment.verify_snapshots([*data['inputs'], data['executable'], data['map'], data['log']])
            deployment.verify_snapshot(ref)
            previous.append((ref, report))
        coverage(origins, source, target, previous, [])
        args.output.mkdir()
        reports, failures = [], {}
        for name in names:
            print(f'Static link qualification: {name}', flush=True)
            output = args.output / name
            try:
                report = qualify(args, origins, source, target, name, output)
                reports.append(save_qualification(output / 'qualification.json', report))
            except EVIDENCE_ERRORS + (subprocess.SubprocessError,) as exc:
                failures[name] = str(exc)
        summary = coverage(origins, source, target, previous, reports)
        body = {'schemaVersion': BATCH, 'archiveOriginIdentity': origins['reconciliationIdentity'],
                'testsFailed': failures, 'staticExecutionPerformed': False, 'semanticApproval': False, **summary}
        path = args.output / 'coverage.json'
        publish_checked(path, deployment.seal(body, 'coverageIdentity'), lambda result: checked_receipt(
            result, identity_key='coverageIdentity', schema=BATCH))
        print(json.dumps({k: v for k, v in body.items() if k.endswith('Count') or k == 'testsFailed'}))
        print(path)
        return 3 if failures else 0
    except EVIDENCE_ERRORS + (subprocess.SubprocessError,) as exc:
        print(f'GMP static qualification error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
