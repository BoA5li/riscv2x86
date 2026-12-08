#!/usr/bin/env python3
"""Identify additional GMP tests and replay Libtool staging in isolation."""
import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from qualify_gmp_static import (
    BATCH, EVIDENCE_ERRORS, ORIGINS, SCHEMA as QUALIFICATION, VERIFIED,
    archive_members, checked_receipt, checked_records, deployment, replay_chain, unique,
)
from reconcile_gmp_archive_members import log_evidence

from riscv2x86_py.project_acquisition import publish_checked
from riscv2x86_py.project_archive_provenance import blob
from riscv2x86_py.project_compile_context import digest
from riscv2x86_py.project_source_release import replay as replay_release
from riscv2x86_py.verification_inputs import input_boundary

SCHEMA = 'riscv2x86.gmp-static-followup.v1'
DIRECT = 'direct_archive_input_confirmed'
STAGED = 'libtool_staging_correlated'
IDENTIFIER = re.compile(rb'[A-Za-z_][A-Za-z_0-9]*')


def qualification_test_name(report):
    if 'testName' in report:
        name = report['testName']
        if not isinstance(name, str) or not name or Path(name).name != name:
            raise ValueError('GMP_FOLLOWUP_PRIOR_TEST_NAME_INVALID')
        return name

    # Earlier receipts recorded the captured link action on each side.
    # The replay output itself is always named test-program.
    names = []
    for key, machine in (('source', 243), ('target', 62)):
        side = report[key]
        outputs = set()
        for ref in side['inputs'][1:]:
            path = Path(ref['path'])
            if path.suffix != '.json':
                continue
            deployment.verify_snapshot(ref)
            if deployment.read(path).get('schemaVersion') != 'riscv2x86.project-build-records.v1':
                continue
            records = checked_records(path)
            deployment.verify_snapshot(ref)
            for action in records['actions']:
                if action['actionIdentity'] == side['testActionIdentity'] and action['kind'] == 'link':
                    output = action.get('observedOutput') or {}
                    if (output.get('elfHeader') or {}).get('machine') == machine and output.get('path'):
                        outputs.add(output['path'])
        output = unique(list(outputs), f'GMP_FOLLOWUP_PRIOR_TEST_LINK_NOT_UNIQUE:{key}')
        names.append(Path(output).name)
    if names[0] != names[1] or not names[0]:
        raise ValueError('GMP_FOLLOWUP_PRIOR_TEST_NAME_MISMATCH')
    return names[0]


def pending_contexts(origins, coverage):
    roster = {row['contextIdentity']: row for row in origins['contexts']}
    covered = {row['contextIdentity']: row for row in coverage['contexts']}
    if (coverage['archiveOriginIdentity'] != origins['reconciliationIdentity']
            or roster.keys() != covered.keys()
            or len(roster) != len(origins['contexts']) or len(covered) != len(coverage['contexts'])
            or any(row['occurrenceIdentities'] != covered[key]['occurrenceIdentities']
                   for key, row in roster.items())):
        raise ValueError('GMP_FOLLOWUP_ROSTER_MISMATCH')
    pending, prior = [], {}
    for key, row in roster.items():
        refs = covered[key]['verifiedQualifications']
        if not refs:
            pending.append(row)
        for ref in refs:
            path = ref['path']
            if path not in prior:
                deployment.verify_snapshot(ref)
                report = checked_receipt(path, identity_key='qualificationIdentity', schema=QUALIFICATION)
                deployment.verify_snapshot(ref)
                if (report['archiveOriginIdentity'] != origins['reconciliationIdentity']
                        or report['source']['archiveInventoryIdentity'] != origins['archiveInventoryIdentity']):
                    raise ValueError('GMP_FOLLOWUP_PRIOR_ARCHIVE_MISMATCH')
                rows = {r['contextIdentity']: r for r in report['contexts'] if r['status'] == VERIFIED}
                prior[path] = (ref, qualification_test_name(report), rows)
            known, _, rows = prior[path]
            if known != ref or key not in rows or rows[key]['occurrenceIdentities'] != row['occurrenceIdentities']:
                raise ValueError('GMP_FOLLOWUP_PRIOR_COVERAGE_MISMATCH')
    total = sum(len(row['occurrenceIdentities']) for row in roster.values())
    remaining = sum(len(row['occurrenceIdentities']) for row in pending)
    if total != coverage['occurrenceCount'] or total - remaining != coverage['verifiedOccurrenceCount']:
        raise ValueError('GMP_FOLLOWUP_COVERAGE_COUNT_MISMATCH')
    return pending, {name for _, name, _ in prior.values()}


def symbol_alias(name):
    return re.sub(r'^__gmp([zqfn]?)_', r'mp\1_', name)


def member_symbols(members):
    definitions, imports, exporters = {}, {}, defaultdict(set)
    for member in members:
        elf = deployment.parse(member['bytes'], readonly=True)
        if elf['machine'] != 243 or elf['elfType'] != 1:
            raise ValueError('GMP_FOLLOWUP_RV64_MEMBER_REQUIRED')
        offset = member['headerOffset']
        symbols = [s for s in elf['staticSymbols'] if s['name'] and s['binding'] in (1, 2)]
        definitions[offset] = {s['name'] for s in symbols if s['defined'] and s['type'] == 2}
        imports[offset] = {s['name'] for s in symbols if not s['defined']}
        for name in definitions[offset]:
            exporters[name].add(offset)
    reverse = defaultdict(set)
    for offset, names in imports.items():
        for name in names:
            if len(exporters[name]) == 1:
                reverse[next(iter(exporters[name]))].add(offset)
    return definitions, reverse


def test_plan(source, builds, tried, entries, definitions, reverse):
    by_token = defaultdict(set)
    direct = defaultdict(set)
    for row, member in entries:
        key, offset = row['contextIdentity'], member['headerOffset']
        frontier, seen = {offset}, {offset}
        # Two archive-member dependency hops give hints without expanding every GMP test.
        for _ in range(2):
            frontier = {caller for node in frontier for caller in reverse[node]} - seen
            seen.update(frontier)
        for node in seen:
            for name in definitions[node]:
                for token in {name, symbol_alias(name), name.removeprefix('__gmp'), name.removeprefix('__')}:
                    if token:
                        by_token[token.encode()].add(key)
                        if node == offset:
                            direct[token.encode()].add(key)

    @lru_cache(maxsize=None)
    def makefile_text(path):
        return path.read_bytes() if path.is_file() else b''

    tests = []
    for path in sorted((source / 'tests').rglob('t-*.c')):
        relative = path.relative_to(source)
        if path.stem in tried:
            continue
        pattern = rb'(?<![\w-])' + re.escape(os.fsencode(path.stem)) + rb'(?![\w-])'
        makefiles = [build / relative.parent / 'Makefile' for build in builds]
        if any(not re.search(pattern, makefile_text(path)) for path in makefiles):
            continue
        source_ref, source_content = deployment.snapshot_content(path)
        tokens = set(IDENTIFIER.findall(source_content.raw))
        hits = {key for token in tokens for key in by_token.get(token, ())}
        if hits:
            tests.append({
                'testName': path.stem, 'testDirectory': str(relative.parent),
                'source': source_ref, 'contexts': sorted(hits),
                'directContexts': sorted({key for token in tokens for key in direct.get(token, ())}),
            })
    weights = {row['contextIdentity']: len(row['occurrenceIdentities']) for row, _ in entries}
    ready_to_link = {row['contextIdentity'] for row, _ in entries if row['status'] == DIRECT}
    matched = set()
    ranked = []
    while tests:
        def priority(test):
            new = set(test['contexts']) - matched
            return (-sum(weights[key] for key in new & ready_to_link),
                    -sum(weights[key] for key in new),
                    -sum(weights[key] for key in new.intersection(test['directContexts'])),
                    test['testDirectory'], test['testName'])
        test = min(tests, key=priority)
        tests.remove(test)
        direct_count, total_count, *_ = priority(test)
        test['newHintedDirectOriginOccurrenceCount'] = -direct_count
        test['newHintedOccurrenceCount'] = -total_count
        if test['newHintedOccurrenceCount'] == 0:
            break
        matched.update(test['contexts'])
        ranked.append(test)
    return ranked, sorted(weights.keys() - matched)


def replay_staging(entries, chain, records, origins, output):
    config_path = Path(records['captureConfig'])
    config = deployment.read(config_path)
    actions = {a['actionIdentity']: a for a in records['actions']}
    selected = [actions[key] for key in chain['selection']['operationIdentities']]
    build = Path(chain['recordsPath']).parent / 'build'
    log_ref = origins['buildLog']
    snapshot, log = deployment.snapshot_content(log_ref['path'])
    if snapshot != log_ref or Path(log_ref['resolvedPath']) != build.parent / 'build.log':
        raise ValueError('GMP_FOLLOWUP_BUILD_LOG_MISMATCH')
    stage, appends = log_evidence(log.raw.decode('utf-8', errors='replace'), build, selected)
    by_action = defaultdict(dict)
    for row, _ in entries:
        obj, relation = row['object'], row['archiveInput']
        action = actions[row['compileActionIdentity']]
        hints = stage[relation['resolvedPath']]
        lines = appends[relation['archiveActionIdentity']]
        if (action['kind'] != 'compile' or action.get('observedOutput') != obj
                or action.get('exitStatusObserved') is not True or action.get('observedReturnCode') != 0
                or action['observedInvocationInterval']['finish'] >= relation['archiveStartedMonotonicNs']
                or obj['digest'] != relation['digest']
                or hints != row['stagingLogEntries'] or lines != row['archiveAppendLogLines']
                or len(hints) != 1 or hints[0]['source'] != obj['resolvedPath']
                or len(lines) != 1 or hints[0]['line'] >= lines[0]
                or relation['path'] in by_action[relation['archiveActionIdentity']]):
            raise ValueError('GMP_FOLLOWUP_STAGING_BINDING_MISMATCH')
        by_action[relation['archiveActionIdentity']][relation['path']] = row

    output.mkdir()
    archive = output / Path(chain['archivePath']).name
    receipts, steps = [], []
    for index, action in enumerate(selected, 1):
        evidence = action['archiveOperationEvidence']
        before = evidence['before']
        effective = before.get('responseExpansion', {}).get('effectiveArguments', before['arguments'])
        executable = action['arguments'][0]
        # Imported actions retain the executable and the archive profile.
        # The wrapper's tool key is only present in the invocation capture.
        profiles = config['archiveCapture']['tools']
        expected_digests = {
            tool['digest'] for name, tool in config['tools'].items()
            if tool['path'] == executable and profiles.get(name, {}).get('profile') == before['profile']
        }
        if effective is None or not expected_digests or expected_digests != {digest(executable)}:
            raise ValueError('GMP_FOLLOWUP_ARCHIVER_CHANGED')
        expected_before = before['archive'].get('digest')
        if (digest(archive) if archive.is_file() else None) != expected_before:
            raise ValueError('GMP_FOLLOWUP_ARCHIVE_REPLAY_CHAIN_GAP')
        operation = output / f'operation-{index:03}'
        operation.mkdir()
        arguments = []
        bindings = by_action.pop(action['actionIdentity'], {})
        for number, item in enumerate(before['inputs']):
            local = operation / f'{number:04}' / Path(item['path']).name
            local.parent.mkdir()
            row = bindings.pop(item['path'], None)
            if row is None:
                local.write_bytes(blob(config_path.parent, item))
            else:
                obj = row['object']
                ref, content = deployment.snapshot_content(obj['path'])
                if ref != {key: obj[key] for key in ('path', 'resolvedPath', 'digest')}:
                    raise ValueError('GMP_FOLLOWUP_COMPILER_OBJECT_CHANGED')
                original = local.parent / 'compiler-output'
                original.write_bytes(content.raw)
                try:
                    os.link(original, local)
                    method = 'hardlink'
                except OSError:
                    local.write_bytes(original.read_bytes())
                    method = 'copy'
                if digest(local) != item['digest'] or (method == 'hardlink' and not local.samefile(original)):
                    raise ValueError('GMP_FOLLOWUP_REPLAY_STAGING_BYTES_DIFFER')
                receipts.append({'contextIdentity': row['contextIdentity'],
                                 'compileActionIdentity': row['compileActionIdentity'],
                                 'archiveActionIdentity': action['actionIdentity'],
                                 'occurrenceIdentities': row['occurrenceIdentities'],
                                 'object': ref, 'stagedObject': deployment.snapshot(local),
                                 'historicalInputPath': item['path'], 'method': method})
            arguments.append(str(local))
        if bindings:
            raise ValueError('GMP_FOLLOWUP_STAGING_INPUT_MISSING')
        flags = effective[:1] if before['plan']['operation'] == 'append' else effective[:-1]
        argv = [executable, *flags, str(archive), *arguments]
        logpath = operation / 'archive.log'
        with logpath.open('x') as stream:
            result = subprocess.run(argv, cwd=operation, env=dict(os.environ, LC_ALL='C'),
                                    stdout=stream, stderr=subprocess.STDOUT, timeout=120)
        expected = evidence['after']['archive']['digest']
        actual = digest(archive) if archive.is_file() else None
        steps.append({'archiveActionIdentity': action['actionIdentity'], 'returnCode': result.returncode,
                      'expectedDigest': expected, 'observedDigest': actual, 'log': deployment.snapshot(logpath)})
        if result.returncode or actual != expected:
            break
    complete = len(steps) == len(selected) and all(
        not step['returnCode'] and step['expectedDigest'] == step['observedDigest'] for step in steps)
    if complete and (by_action or len(receipts) != len(entries) or digest(archive) != chain['archiveDigest']):
        raise ValueError('GMP_FOLLOWUP_ARCHIVE_REPLAY_CLOSURE_MISMATCH')
    return {'reproducedArchiveMatches': complete, 'steps': steps, 'stagedObjects': receipts,
            'historicalOperationCaptureVerified': False}


def collect(args):
    origins = checked_receipt(args.archive_origins, identity_key='reconciliationIdentity', schema=ORIGINS)
    coverage = checked_receipt(args.coverage, identity_key='coverageIdentity', schema=BATCH)
    chain = deployment.read(args.archive_chain)
    replay_chain(chain)
    if chain['inventoryIdentity'] != origins['archiveInventoryIdentity'] or not chain['selection']['complete']:
        raise ValueError('GMP_FOLLOWUP_ARCHIVE_MISMATCH')
    pending, tried = pending_contexts(origins, coverage)
    ref, content = deployment.snapshot_content(chain['archivePath'])
    if ref['digest'] != chain['archiveDigest']:
        raise ValueError('GMP_FOLLOWUP_ARCHIVE_CHANGED')
    members = archive_members(content, readonly=True)
    relations = chain['selection']['members']
    if (len(members) != len(relations) or any(
            (m['name'], m['digest']) != (Path(r['path']).name, r['digest'])
            for m, r in zip(members, relations))):
        raise ValueError('GMP_FOLLOWUP_MEMBER_CHAIN_MISMATCH')
    by_digest = defaultdict(list)
    for member, relation in zip(members, relations):
        by_digest[member['digest']].append((relation, member))
    groups = defaultdict(list)
    for row in pending:
        if row['status'] in (DIRECT, STAGED):
            relation = row['archiveInput']
            bound, member = unique(by_digest[relation['digest']], 'GMP_FOLLOWUP_MEMBER_NOT_UNIQUE')
            if bound != relation or row['object']['digest'] != bound['digest']:
                raise ValueError('GMP_FOLLOWUP_MEMBER_RELATION_MISMATCH')
            groups[row['status']].append((row, member))

    records_path = Path(chain['recordsPath'])
    source_proof = records_path.parent / 'source.json'
    proof = deployment.read(source_proof)
    if replay_release(source_proof) != proof['releaseIdentity']:
        raise ValueError('GMP_FOLLOWUP_SOURCE_RELEASE_CHANGED')
    symbols, reverse = member_symbols(members)
    builds = [records_path.parent / 'build']
    if args.target_build:
        if not (args.target_build / 'tests/Makefile').is_file():
            raise ValueError('GMP_FOLLOWUP_TARGET_TEST_BUILD_REQUIRED')
        builds.append(args.target_build)
    tests, unmatched = test_plan(Path(proof['sourceRoot']), builds, tried,
                                 groups[DIRECT] + groups[STAGED], symbols, reverse)
    staging = None
    if args.staging_output and groups[STAGED]:
        try:
            staging = replay_staging(groups[STAGED], chain, checked_records(records_path),
                                     origins, args.staging_output)
        except EVIDENCE_ERRORS + (subprocess.SubprocessError,) as exc:
            staging = {'reproducedArchiveMatches': False, 'steps': [], 'stagedObjects': [],
                       'historicalOperationCaptureVerified': False, 'blocker': str(exc)}
    deployment.verify_snapshot(ref)
    return deployment.seal({
        'schemaVersion': SCHEMA, 'coverageIdentity': coverage['coverageIdentity'],
        'archiveOriginIdentity': origins['reconciliationIdentity'],
        'archiveInventoryIdentity': chain['inventoryIdentity'],
        'pendingOccurrenceStatusCounts': dict(Counter(
            row['status'] for row in pending for _ in row['occurrenceIdentities'])),
        'pendingOccurrenceCount': sum(len(row['occurrenceIdentities']) for row in pending),
        'referenceTests': sorted(tried), 'testHints': tests, 'contextsWithoutTestHint': unmatched,
        'stagingReplay': staging, 'newlyVerifiedOccurrenceCount': 0, 'semanticApproval': False,
    }, 'followupIdentity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('archive-origins', 'archive-chain', 'coverage', 'output'):
        parser.add_argument('--' + name, type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument('--target-build', type=lambda p: Path(p).resolve())
    parser.add_argument('--staging-output', type=lambda p: Path(p).resolve())
    args = parser.parse_args()
    try:
        with input_boundary():
            report = collect(args)
        publish_checked(args.output, report, lambda path: checked_receipt(
            path, identity_key='followupIdentity', schema=SCHEMA))
        staging = report['stagingReplay']
        print(json.dumps({'pendingOccurrenceStatusCounts': report['pendingOccurrenceStatusCounts'],
                          'testHints': [{k: row[k] for k in ('testName', 'testDirectory',
                                                             'newHintedOccurrenceCount',
                                                             'newHintedDirectOriginOccurrenceCount')}
                                        for row in report['testHints'][:5]],
                          'contextsWithoutTestHint': len(report['contextsWithoutTestHint']),
                          'archiveReproduced': None if staging is None else staging['reproducedArchiveMatches'],
                          'stagedContextCount': 0 if staging is None else len(staging['stagedObjects']),
                          'stagingBlocker': None if staging is None else staging.get('blocker'),
                          'firstArchiveMismatch': next((step for step in staging['steps']
                                                        if step['returnCode'] or
                                                        step['expectedDigest'] != step['observedDigest']), None)
                          if staging else None}))
        print(args.output)
        return 3 if staging is not None and not staging['reproducedArchiveMatches'] else 0
    except EVIDENCE_ERRORS + (subprocess.SubprocessError,) as exc:
        print(f'GMP static followup error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
