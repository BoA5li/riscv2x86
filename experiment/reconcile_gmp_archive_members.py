#!/usr/bin/env python3
"""Correlate RV64 object provenance with original GMP Libtool build-log evidence."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import shlex
import sys

from qualify_gmp_campaign import EVIDENCE_ERRORS, SCHEMA as QUALIFICATION, deployment
from qualify_gmp_instances import checked_receipt

from riscv2x86_py.project_acquisition import publish_checked
from riscv2x86_py.project_archive_provenance import replay_chain
from riscv2x86_py.project_compile_context import digest, read_content
from riscv2x86_py.verification_inputs import input_boundary

SCHEMA = 'riscv2x86.gmp-archive-member-reconciliation.v1'
BLOCKER = 'source_shared_library_object_route_required'
PREFIX = 'libtool: link: '


def log_evidence(log, build, archive_actions):
    """Recognize data-only Libtool log forms, without interpreting shell commands."""
    stage = defaultdict(list)
    appends = defaultdict(list)
    by_arguments = defaultdict(list)
    for action in archive_actions:
        by_arguments[tuple(action['arguments'][1:])].append(action['actionIdentity'])
    for number, line in enumerate(log.splitlines(), 1):
        if not line.startswith(PREFIX):
            continue
        try:
            words = shlex.split(line[len(PREFIX):])
        except ValueError:
            continue
        if not words:
            continue
        for action in by_arguments.get(tuple(words[1:]), ()):
            appends[action].append(number)
        if len(words) != 7 or words[0] != 'ln' or words[3:5] != ['||', 'cp']:
            continue
        if words[1:3] != words[5:] or any(p.startswith('-') for p in words[1:3]):
            continue
        origin, target = [(build / word).resolve() for word in words[1:3]]
        if origin != target and origin.is_relative_to(build) and target.is_relative_to(build):
            stage[str(target)].append({'source': str(origin), 'line': number})
    return stage, appends


def attribute(object_file, capture, matches, stage, appends):
    if len(matches) != 1:
        return {'status': 'archive_member_digest_not_unique', 'memberCount': len(matches)}
    member = matches[0]
    result = {'archiveInput': member}
    interval = capture.get('observedInvocationInterval', {})
    start, finish = interval.get('start'), interval.get('finish')
    if not (type(start) is int and type(finish) is int
            and start <= finish < member['archiveStartedMonotonicNs']):
        return dict(result, status='compile_before_archive_unconfirmed')
    source = object_file['resolvedPath']
    target = member['resolvedPath']
    if source == target:
        return dict(result, status='direct_archive_input_confirmed')

    hints = stage.get(target, [])
    order = appends.get(member['archiveActionIdentity'], [])
    result.update(stagingLogEntries=hints, archiveAppendLogLines=order)
    if len(hints) == 1 and hints[0]['source'] == source and len(order) == 1 and hints[0]['line'] < order[0]:
        return dict(result, status='libtool_staging_correlated')
    return dict(result, status='libtool_staging_evidence_incomplete')


def collect(qualification_path, chain_path):
    report = checked_receipt(qualification_path, identity_key='qualificationIdentity', schema=QUALIFICATION)
    chain = deployment.read(chain_path)
    replay_chain(chain)
    records_path = Path(chain['recordsPath'])
    deployment.verify_snapshot(next(ref for ref in report['captureReferences']['source']
                                    if Path(ref['path']).resolve() == records_path))
    capture = deployment.read(records_path)
    if capture['stageSelection'] != 'build' or not chain['selection']['complete']:
        raise ValueError('GMP_ARCHIVE_BUILD_CHAIN_REQUIRED')
    run, = (row for row in capture['runRecords'] if row['stage'] == 'build' and row['returnCode'] == 0)
    state = deployment.read(records_path.parent / 'run-status.json')
    deployment.checked(state, 'stateIdentity')
    step, = (row for row in state['stages'] if row['stage'] == 'build' and row['returnCode'] == 0)
    log_path = Path(step['logPath'])
    if log_path.resolve() != records_path.parent / 'build.log':
        raise ValueError('GMP_ARCHIVE_BUILD_LOG_PATH_MISMATCH')
    build = Path(run['directory']).resolve(strict=True)
    config = Path(capture['captureConfig'])
    if (build != records_path.parent / 'build'
            or str(config) not in step['command'] or str(build) not in step['command']):
        raise ValueError('GMP_ARCHIVE_BUILD_LOG_CONTEXT_MISMATCH')
    log_ref, content = deployment.snapshot_content(log_path)
    actions = {row['actionIdentity']: row for row in capture['actions']}
    stage, appends = log_evidence(content.raw.decode('utf-8', errors='replace'), build,
                                  [actions[key] for key in chain['selection']['operationIdentities']])
    captures = defaultdict(list)
    for member in chain['selection']['members']:
        captures[member['digest']].append(member)

    contexts, statuses = [], Counter()
    by_context = defaultdict(list)
    for row in report['occurrences']:
        if row['status'] == BLOCKER:
            by_context[row['contextIdentity']].append(row['occurrenceIdentity'])
    for row in report['contexts']:
        key = row['contextIdentity']
        if key not in by_context:
            continue
        deployment.verify_snapshot(row['bindingBundle'])
        bundle = deployment.read(row['bindingBundle']['path'])
        path = bundle['nativeInputReceiptPath']
        if digest(path) != bundle['nativeInputReceiptDigest']:
            raise ValueError('GMP_ARCHIVE_SOURCE_RECEIPT_CHANGED')
        receipt = deployment.read(path)
        context = receipt['context']
        action = context['originalAction']
        if (context['contextIdentity'] != key
                or receipt['analysisInputIdentity'] != row['analysisInputIdentity']
                or actions.get(action['actionIdentity']) != action or action['kind'] != 'compile'
                or action.get('exitStatusObserved') is not True or action.get('observedReturnCode') != 0):
            raise ValueError('GMP_ARCHIVE_SOURCE_ACTION_MISMATCH')
        obj = action['observedOutput']
        if (obj.get('elfHeader') or {}).get('machine') != 243:
            raise ValueError('GMP_ARCHIVE_RV64_OBJECT_REQUIRED')
        deployment.verify_snapshot({k: obj[k] for k in ('path', 'resolvedPath', 'digest')})
        result = attribute(obj, action, captures[obj['digest']], stage, appends)
        occurrences = by_context[key]
        statuses[result['status']] += len(occurrences)
        contexts.append(dict(result, contextIdentity=key, occurrenceIdentities=occurrences,
                             compileActionIdentity=action['actionIdentity'], object=obj))
    if len(contexts) != len(by_context):
        raise ValueError('GMP_ARCHIVE_CONTEXT_CLOSURE_MISMATCH')
    return deployment.seal({
        'schemaVersion': SCHEMA, 'qualificationIdentity': report['qualificationIdentity'],
        'archiveInventoryIdentity': chain['inventoryIdentity'], 'buildLog': log_ref,
        'contextCount': len(contexts), 'occurrenceCount': sum(statuses.values()),
        'occurrenceStatusCounts': dict(statuses), 'contexts': contexts,
        'stagingOperationCaptureVerified': False, 'staticTestLinkVerified': False,
        'semanticApproval': False,
    }, 'reconciliationIdentity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qualification', 'archive-chain', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        with input_boundary():
            result = collect(args.qualification, args.archive_chain)
        publish_checked(args.output, result, lambda path: checked_receipt(
            path, identity_key='reconciliationIdentity', schema=SCHEMA))
        print(json.dumps({key: value for key, value in result.items() if key.endswith(('Count', 'Counts'))}))
        return 0
    except EVIDENCE_ERRORS + (StopIteration,) as exc:
        print(f'GMP archive reconciliation error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
