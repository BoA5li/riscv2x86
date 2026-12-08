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
from reconcile_gmp_archive_members import SCHEMA as ORIGINS, log_evidence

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
FOLLOWUP = 'riscv2x86.gmp-static-followup.v1'
STAGED = 'libtool_staging_correlated'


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
    evidence = {'archiveInventoryIdentity': chain['inventoryIdentity'], 'inputs': refs,
                'testActionIdentity': entry['actionIdentity'], 'command': argv,
                'directory': link['directory'], 'testSourceDigests': signature,
                'executable': deployment.snapshot(exe), 'map': deployment.snapshot(mapfile),
                'log': deployment.snapshot(log), 'contributions': audit}
    return evidence, archive_pairs(content, chain), member_functions(audit)


def member_functions(audit):
    functions = defaultdict(set)
    for row in audit['observedMemberSelections']:
        if row['inputSection']['flags'] & 4:
            functions[row['memberHeaderOffset']].update(
                symbol['finalSymbol']['name'] for symbol in row['attributedDefinitions']
                if symbol['finalSymbol']['type'] == 2)
    return functions


def archive_pairs(content, chain):
    members = archive_members(content, readonly=True)
    relations = chain['selection']['members']
    if len(members) != len(relations) or any(
            member['digest'] != relation['digest'] or member['name'] != Path(relation['path']).name
            for member, relation in zip(members, relations)):
        raise ValueError('STATIC_ARCHIVE_MEMBER_CHAIN_MISMATCH')
    return list(zip(members, relations))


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


def staging_bindings(origins, chain, actions, pairs, evidence):
    if evidence is None:
        return {}
    report_ref, archive_ref = evidence['followup'], evidence['reproducedArchive']
    deployment.verify_snapshots([report_ref, archive_ref])
    report = checked_receipt(report_ref['path'], identity_key='followupIdentity', schema=FOLLOWUP)
    replay = report['stagingReplay']
    if (report['archiveOriginIdentity'] != origins['reconciliationIdentity']
            or report['archiveInventoryIdentity'] != chain['inventoryIdentity']
            or not replay or replay['reproducedArchiveMatches'] is not True
            or archive_ref['digest'] != chain['archiveDigest']):
        raise ValueError('STATIC_STAGING_REPLAY_ARCHIVE_MISMATCH')
    by_action = {action['actionIdentity']: action for action in actions}
    operation_ids = chain['selection']['operationIdentities']
    steps = replay['steps']
    if [step['archiveActionIdentity'] for step in steps] != operation_ids or not steps:
        raise ValueError('STATIC_STAGING_REPLAY_OPERATION_MISMATCH')
    for step, key in zip(steps, operation_ids):
        expected = by_action[key]['archiveOperationEvidence']['after']['archive']['digest']
        if step['returnCode'] != 0 or step['expectedDigest'] != expected or step['observedDigest'] != expected:
            raise ValueError('STATIC_STAGING_REPLAY_OPERATION_MISMATCH')
    rows = {row['contextIdentity']: row for row in origins['contexts'] if row['status'] == STAGED}
    archive_names = Counter(member['name'] for member, _ in pairs)
    used_offsets, bindings = set(), {}
    for receipt in replay['stagedObjects']:
        key = receipt['contextIdentity']
        if key not in rows or key in bindings:
            raise ValueError('STATIC_STAGING_REPLAY_CONTEXT_MISMATCH')
        row = rows[key]
        relation = row['archiveInput']
        member, _ = unique([(m, r) for m, r in pairs if r == relation],
                           'STATIC_STAGING_REPLAY_MEMBER_NOT_UNIQUE')
        action = by_action[row['compileActionIdentity']]
        obj = receipt['object']
        finish = action.get('observedInvocationInterval', {}).get('finish')
        if (receipt['occurrenceIdentities'] != row['occurrenceIdentities']
                or receipt['compileActionIdentity'] != row['compileActionIdentity']
                or receipt['archiveActionIdentity'] != relation['archiveActionIdentity']
                or receipt['historicalInputPath'] != relation['path']
                or action['kind'] != 'compile' or not action.get('observedCompileInputs')
                or action.get('exitStatusObserved') is not True or action.get('observedReturnCode') != 0
                or action['observedOutput'] != row['object']
                or obj != {k: row['object'][k] for k in ('path', 'resolvedPath', 'digest')}
                or type(finish) is not int or finish >= relation['archiveStartedMonotonicNs']
                or not obj['digest'] == receipt['stagedObject']['digest'] == member['digest']
                or archive_names[member['name']] != 1
                or member['headerOffset'] in used_offsets):
            raise ValueError('STATIC_STAGING_REPLAY_MEMBER_BINDING_MISMATCH')
        deployment.verify_snapshots([obj, receipt['stagedObject']])
        used_offsets.add(member['headerOffset'])
        bindings[key] = (member, action)
    deployment.verify_snapshots([report_ref, archive_ref])
    return bindings


def target_staging_origins(chain, records, pairs):
    records_path = Path(chain['recordsPath'])
    build = records_path.parent / 'build'
    state = deployment.read(records_path.parent / 'run-status.json')
    deployment.checked(state, 'stateIdentity')
    run = unique([r for r in records['runRecords'] if r['stage'] == 'build'
                  and r['returnCode'] == 0], 'STATIC_TARGET_BUILD_RUN_NOT_UNIQUE')
    step = unique([r for r in state['stages'] if r['stage'] == 'build'
                   and r['returnCode'] == 0], 'STATIC_TARGET_BUILD_STEP_NOT_UNIQUE')
    if (records['stageSelection'] != 'build' or Path(run['directory']).resolve() != build
            or Path(step['logPath']).resolve() != build.parent / 'build.log'
            or records['captureConfig'] not in step['command'] or str(build) not in step['command']):
        raise ValueError('STATIC_TARGET_STAGING_BUILD_LOG_CONTEXT_MISMATCH')
    log_ref, log = deployment.snapshot_content(step['logPath'])
    actions = {a['actionIdentity']: a for a in records['actions']}
    selected = [actions[key] for key in chain['selection']['operationIdentities']]
    stages, appends = log_evidence(log.raw.decode('utf-8', errors='replace'), build, selected)
    by_object = defaultdict(list)
    for action in actions.values():
        obj = action.get('observedOutput')
        if (action['kind'] == 'compile' and obj and action.get('observedCompileInputs')
                and action.get('exitStatusObserved') is True and action.get('observedReturnCode') == 0
                and (obj.get('elfHeader') or {}).get('machine') == 62):
            by_object[output_key(obj)].append(action)
    name_counts = Counter(member['name'] for member, _ in pairs)
    rows = []
    for member, relation in pairs:
        hints = stages.get(relation['resolvedPath'], [])
        append = appends.get(relation['archiveActionIdentity'], [])
        if (len(hints) != 1 or len(append) != 1 or hints[0]['line'] >= append[0]
                or name_counts[member['name']] != 1 or by_object.get(output_key(relation))):
            continue
        candidates = by_object.get((hints[0]['source'], relation['digest']), [])
        if len(candidates) != 1:
            continue
        action = candidates[0]
        interval = action.get('observedInvocationInterval', {})
        start, finish = interval.get('start'), interval.get('finish')
        if not (type(start) is int and type(finish) is int
                and start <= finish < relation['archiveStartedMonotonicNs']):
            continue
        rows.append({
            'status': STAGED, 'contextIdentity': str(member['headerOffset']),
            'occurrenceIdentities': [], 'compileActionIdentity': action['actionIdentity'],
            'object': action['observedOutput'], 'archiveInput': relation,
            'stagingLogEntries': hints, 'archiveAppendLogLines': append,
        })
    return deployment.seal({
        'archiveInventoryIdentity': chain['inventoryIdentity'], 'buildLog': log_ref, 'contexts': rows,
    }, 'reconciliationIdentity')


def target_staging_evidence(chain, output):
    from plan_gmp_static_followup import replay_staging

    records = checked_records(chain['recordsPath'])
    ref, content = deployment.snapshot_content(chain['archivePath'])
    if ref['digest'] != chain['archiveDigest']:
        raise ValueError('STATIC_TARGET_STAGING_ARCHIVE_CHANGED')
    pairs = archive_pairs(content, chain)
    origins = target_staging_origins(chain, records, pairs)
    if not origins['contexts']:
        raise ValueError('STATIC_TARGET_STAGING_BINDINGS_NOT_FOUND')
    output.mkdir()
    entries = [(row, None) for row in origins['contexts']]
    replay = replay_staging(entries, chain, records, origins, output / 'archive-replay')
    path = output / 'followup.json'
    publish_checked(path, deployment.seal({
        'schemaVersion': FOLLOWUP, 'archiveOriginIdentity': origins['reconciliationIdentity'],
        'archiveInventoryIdentity': chain['inventoryIdentity'], 'stagingReplay': replay,
    }, 'followupIdentity'), lambda result: checked_receipt(
        result, identity_key='followupIdentity', schema=FOLLOWUP))
    if not replay['reproducedArchiveMatches']:
        raise ValueError(f'STATIC_TARGET_STAGING_ARCHIVE_REPLAY_FAILED:{path}')
    return {'followup': deployment.snapshot(path), 'reproducedArchive': deployment.snapshot(
        output / 'archive-replay' / Path(chain['archivePath']).name)}


def target_compile_members(chain, records, pairs, staging_evidence=None):
    producers = compile_members(records['actions'], pairs)
    if staging_evidence:
        origins = target_staging_origins(chain, records, pairs)
        staged = staging_bindings(origins, chain, records['actions'], pairs, staging_evidence)
        if staged.keys() != {row['contextIdentity'] for row in origins['contexts']}:
            raise ValueError('STATIC_TARGET_STAGING_BINDING_CLOSURE_MISMATCH')
        producers.extend(staged.values())
    return producers


def match_context(row, sources, targets, source_functions, target_functions, staging=None):
    staged = (staging or {}).get(row.get('contextIdentity')) if row['status'] == STAGED else None
    if row['status'] != 'direct_archive_input_confirmed' and staged is None:
        return {'status': 'staging_operation_capture_required'}
    source = [staged] if staged else [(member, action) for member, action in sources
                                     if action['actionIdentity'] == row['compileActionIdentity']]
    if len(source) != 1:
        return {'status': 'static_source_compile_member_not_unique'}
    src, action = source[0]
    if (src['digest'] != row['archiveInput']['digest']
            or output_key(action['observedOutput']) != output_key(row['object'] if staged else row['archiveInput'])):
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
    result = {'status': VERIFIED,
            'sourceMember': {'name': src['name'], 'digest': src['digest'], 'offset': src['headerOffset']},
            'targetMember': {'name': dst['name'], 'digest': dst['digest'], 'offset': dst['headerOffset']},
            'targetCompileActionIdentity': target['actionIdentity'],
            'matchedFunctions': sorted(names.intersection(target_functions[dst['headerOffset']]))}
    if staged:
        result['sourceBindingMethod'] = 'libtool_staging_archive_reproduced'
    return result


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


def audit_existing_link(side, chain, machine):
    refs = [*side['inputs'], side['executable'], side['map'], side['log']]
    deployment.verify_snapshots(refs)
    archive, content = deployment.snapshot_content(chain['archivePath'])
    if (side['archiveInventoryIdentity'] != chain['inventoryIdentity']
            or archive not in side['inputs'] or archive['digest'] != chain['archiveDigest']):
        raise ValueError('STATIC_EXISTING_LINK_ARCHIVE_MISMATCH')
    elf = deployment.parse(Path(side['executable']['path']).read_bytes(), readonly=True)
    if (elf['machine'] != machine or elf['elfType'] not in (2, 3)
            or any(name.startswith('libgmp.so') for name in elf['needed'])):
        raise ValueError('STATIC_EXISTING_LINK_ELF_INVALID')
    audit = member_contributions(archive, content.raw, Path(side['map']['path']).read_text(),
                                 side['directory'], elf)
    if audit != side['contributions']:
        raise ValueError('STATIC_EXISTING_LINK_CONTRIBUTION_MISMATCH')
    deployment.verify_snapshots(refs)
    return side, archive_pairs(content, chain), member_functions(audit)


def paired_report(origins, source, target, test_name, src_link, dst_link, staging_evidence=None,
                  target_staging=None):
    src, src_members, src_functions = src_link
    dst, dst_members, dst_functions = dst_link
    if src['testSourceDigests'] != dst['testSourceDigests']:
        raise ValueError('STATIC_SOURCE_TARGET_TEST_SIGNATURE_MISMATCH')
    actions = checked_records(source['recordsPath'])['actions']
    staging = staging_bindings(origins, source, actions, src_members, staging_evidence)
    sources = compile_members(actions, src_members)
    targets = target_compile_members(target, checked_records(target['recordsPath']), dst_members, target_staging)
    rows, target_users = [], Counter()
    for row in origins['contexts']:
        result = match_context(row, sources, targets, src_functions, dst_functions, staging)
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
    report = {
        'schemaVersion': SCHEMA, 'archiveOriginIdentity': origins['reconciliationIdentity'],
        'testName': test_name,
        'source': src, 'target': dst, 'contexts': rows, 'contextCount': len(rows),
        'occurrenceCount': sum(counts.values()), 'occurrenceStatusCounts': dict(counts),
        'staticEvaluationAdapterImplemented': False, 'semanticApproval': False,
    }
    if staging_evidence:
        report['stagingEvidence'] = staging_evidence
    if target_staging:
        report['targetStagingEvidence'] = target_staging
    return deployment.seal(report, 'qualificationIdentity')


def qualify(args, origins, source, target, test_name, output, staging_evidence=None, target_staging=None):
    output.mkdir()
    src = relink(source, args.source_test_records, test_name, 243, output / 'rv64')
    dst = relink(target, args.target_test_records, test_name, 62, output / 'x86-64')
    return paired_report(origins, source, target, test_name, src, dst, staging_evidence, target_staging)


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
        parser.add_argument('--' + name, type=Path, action='append')
    parser.add_argument('--test-name', action='append', help='Repeat to check several paired test links')
    parser.add_argument('--prior-qualification', type=Path, action='append', default=[],
                        help='Include existing compatible per-test reports in coverage accounting')
    parser.add_argument('--staging-followup', type=Path)
    parser.add_argument('--staging-archive', type=Path)
    parser.add_argument('--target-staging-output', type=Path,
                        help='Reproduce the target archive with verified Libtool staging bindings')
    parser.add_argument('--recheck-prior-links', action='store_true')
    args = parser.parse_args()
    if bool(args.staging_followup) != bool(args.staging_archive):
        parser.error('--staging-followup and --staging-archive must be supplied together')
    if args.recheck_prior_links and not args.prior_qualification:
        parser.error('--recheck-prior-links requires --prior-qualification')
    names = list(dict.fromkeys(args.test_name or ([] if args.recheck_prior_links else ['t-powm'])))
    if names and not (args.source_test_records and args.target_test_records):
        parser.error('new tests require both source and target test records')
    try:
        if any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+-]*', name) for name in names):
            raise ValueError('STATIC_TEST_NAME_INVALID')
        origins, source, target = read_chains(args)
        staging = ({'followup': deployment.snapshot(args.staging_followup),
                    'reproducedArchive': deployment.snapshot(args.staging_archive)}
                   if args.staging_followup else None)
        target_staging = (target_staging_evidence(target, args.target_staging_output.resolve())
                          if args.target_staging_output else None)
        if len(names) == 1 and not args.prior_qualification:
            report = qualify(args, origins, source, target, names[0], args.output, staging, target_staging)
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
        if args.recheck_prior_links:
            from plan_gmp_static_followup import qualification_test_name

            for index, (_, old) in enumerate(previous, 1):
                label = f'prior-{index:02d}'
                try:
                    name = qualification_test_name(old)
                    src = audit_existing_link(old['source'], source, 243)
                    dst = audit_existing_link(old['target'], target, 62)
                    report = paired_report(origins, source, target, name, src, dst, staging, target_staging)
                    current = {row['contextIdentity']: row['status'] for row in report['contexts']}
                    if any(row['status'] == VERIFIED and current[row['contextIdentity']] != VERIFIED
                           for row in old['contexts']):
                        raise ValueError('STATIC_PRIOR_LINK_RECHECK_REGRESSION')
                    output = args.output / label
                    output.mkdir()
                    reports.append(save_qualification(output / 'qualification.json', report))
                except EVIDENCE_ERRORS as exc:
                    failures[label] = str(exc)
        for name in names:
            print(f'Static link qualification: {name}', flush=True)
            output = args.output / name
            try:
                report = qualify(args, origins, source, target, name, output, staging, target_staging)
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
