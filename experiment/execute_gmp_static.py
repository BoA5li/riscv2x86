#!/usr/bin/env python3
"""Run the original translator and deploy a qualified GMP archive member."""
import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import sys

from qualify_gmp_campaign import EVIDENCE_ERRORS, SCHEMA as CAMPAIGN, deployment as d
from qualify_gmp_instances import checked_receipt
from qualify_gmp_static import (
    SCHEMA as STATIC, compile_members, match_context, staging_bindings, target_compile_members, unique,
)
from reconcile_gmp_archive_members import SCHEMA as ORIGINS

from riscv2x86_py import native_original_pipeline as original
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import project_build_capture as capture
from riscv2x86_py.native_archive_selection import member_contributions
from riscv2x86_py.native_dependency_evidence import archive_members
from riscv2x86_py.native_dependency_inventory import checked_records
from riscv2x86_py.project_acquisition import StageFailure, publish_checked
from riscv2x86_py.project_archive_provenance import acquire_chain
from riscv2x86_py.project_native_input import execution_environment
from riscv2x86_py.project_tool_resolution import resolve_executable

SCHEMA = 'riscv2x86.gmp-static-execution-baseline.v1'


def archive_layout(members):
    return [(row['name'], row['digest']) for row in members]


def run_command(argv, cwd, env, logdir, timeout):
    code, error = project.command(argv, cwd, env, logdir, timeout)
    if code != 0 or error:
        raise StageFailure(str(logdir), code or 2)


def profile(side, machine, *, origins=None, staging_evidence=None, target_staging=None):
    refs = [*side['inputs'], side['executable'], side['map'], side['log']]
    d.verify_snapshots(refs)
    records_ref = side['inputs'][0]
    archive_ref = unique([ref for ref in side['inputs'] if Path(ref['path']).name == 'libgmp.a'],
                         'STATIC_BASELINE_ARCHIVE_REQUIRED')
    chain = acquire_chain(records_ref['path'], archive_ref['path'])
    if (chain['inventoryIdentity'] != side['archiveInventoryIdentity']
            or not chain['selection']['complete']):
        raise ValueError('STATIC_BASELINE_ARCHIVE_CHAIN_CHANGED')
    records = checked_records(records_ref['path'])
    actions = records['actions']
    operation_ids = set(chain['selection']['operationIdentities'])
    tools = {}
    for kind in ('archive', 'ranlib'):
        paths = sorted({a['arguments'][0] for a in actions if a['actionIdentity'] in operation_ids
                        and a['kind'] == kind})
        tools[kind] = d.snapshot(unique(paths, 'STATIC_ARCHIVE_TOOL_NOT_UNIQUE'))
    archive_raw = Path(archive_ref['path']).read_bytes()
    members = archive_members(archive_raw)
    pairs = list(zip(members, chain['selection']['members'], strict=True))
    if any(m['digest'] != r['digest'] or m['name'] != Path(r['path']).name for m, r in pairs):
        raise ValueError('STATIC_BASELINE_MEMBER_CHAIN_CHANGED')
    final_elf = d.parse(Path(side['executable']['path']).read_bytes(), readonly=True)
    map_audit = member_contributions(archive_ref, archive_raw, Path(side['map']['path']).read_text(),
                                     side['directory'], final_elf)
    if final_elf['machine'] != machine or map_audit != side['contributions']:
        raise ValueError('STATIC_BASELINE_ATTRIBUTION_CHANGED')
    functions = {}
    for row in map_audit['observedMemberSelections']:
        if row['inputSection']['flags'] & 4:
            functions.setdefault(row['memberHeaderOffset'], set()).update(
                s['finalSymbol']['name'] for s in row['attributedDefinitions']
                if s['finalSymbol']['type'] == 2)
    entries = {}
    for ref in side['inputs'][1:]:
        if Path(ref['path']).name.startswith('test-records') or Path(ref['path']).name.startswith('source-test-stage-'):
            entries.update((a['actionIdentity'], a) for a in checked_records(ref['path'])['actions'])
    entry = entries[side['testActionIdentity']]
    link = d.captured_link(entry)
    shared = Path(archive_ref['path']).with_suffix('.so').resolve(strict=True)
    positions = [row['argumentIndex'] for row in link['inputs'] if row['resolvedPath'] == str(shared)]
    if not positions:
        raise ValueError('STATIC_BASELINE_LINK_ARCHIVE_POSITION_REQUIRED')
    provenance = entry['provenance']
    receipt = Path(provenance['configPath']).parent / 'invocations' / (provenance['invocationId'] + '.start.json')
    environment = execution_environment(capture.read(receipt))
    environment['LC_ALL'] = 'C'
    d.verify_snapshots(refs)
    staging = staging_bindings(origins, chain, actions, pairs, staging_evidence)
    producers = (target_compile_members(chain, records, pairs, target_staging)
                 if target_staging else compile_members(actions, pairs))
    for pair in staging.values():
        if pair not in producers:
            producers.append(pair)
    if staging_evidence:
        refs.extend(staging_evidence.values())
    if target_staging:
        refs.extend(target_staging.values())
    refs.extend({k: row[k] for k in ('path', 'resolvedPath', 'digest')} for row in link['inputs'])
    refs.append(link['compiler'])
    return {'machine': machine, 'archive': archive_ref, 'refs': [*refs, *tools.values()],
            'archiveTools': tools, 'layout': archive_layout(members), 'link': link,
            'positions': positions, 'env': environment, 'functions': functions,
            'producers': producers, 'staging': staging}


def rebuild(side, binding, action_id, input_path, expected_symbols, root, timeout):
    members = [m for m, action in side['producers'] if action['actionIdentity'] == action_id
               and (m['name'], m['digest'], m['headerOffset']) ==
               (binding['name'], binding['digest'], binding['offset'])]
    member = unique(members, 'STATIC_BUILD_MEMBER_BINDING_NOT_UNIQUE')
    name = member['name']
    if Path(name).name != name or name in ('.', '..', '') or name.startswith('-'):
        raise ValueError('STATIC_BUILD_MEMBER_NAME_UNSUPPORTED')
    index = unique([i for i, row in enumerate(side['layout']) if row[0] == name],
                   'STATIC_BUILD_MEMBER_NAME_NOT_UNIQUE')
    action = unique([a for m, a in side['producers'] if m is member], 'STATIC_BUILD_COMPILE_ACTION_NOT_UNIQUE')
    compile = project.compile_profile(action)
    root.mkdir()
    obj = root / name
    archive, exe, link_map = (root / n for n in ('libgmp.a', 'test-program', 'link.map'))
    inp = d.snapshot(input_path)
    d.verify_snapshots(side['refs'])
    run_command([compile['compiler']['path'], *compile['flags'], '-c', str(input_path), '-o', str(obj)],
                compile['directory'], compile['environment'], root / 'compile', timeout)
    rebuilt = d.parse(obj.read_bytes(), readonly=True)
    original_elf = d.parse(member['bytes'], readonly=True)
    if (rebuilt['machine'] != side['machine'] or rebuilt['elfType'] != 1
            or rebuilt['abiFlags'] != original_elf['abiFlags']
            or d.definitions(rebuilt) != d.definitions(original_elf)):
        raise ValueError('STATIC_REBUILT_OBJECT_INTERFACE_CHANGED')
    shutil.copyfile(side['archive']['path'], archive)
    run_command([side['archiveTools']['archive']['path'], 'r', str(archive), str(obj)], root, side['env'],
                root / 'replace-member', timeout)
    run_command([side['archiveTools']['ranlib']['path'], str(archive)], root, side['env'],
                root / 'index-archive', timeout)
    archive_raw = archive.read_bytes()
    expected = list(side['layout'])
    expected[index] = (name, d.digest(obj))
    if archive_layout(archive_members(archive_raw)) != expected:
        raise ValueError('STATIC_ARCHIVE_REPLACEMENT_CHANGED_OTHER_MEMBERS')
    argv = d._argv(side['link'], exe, {i: archive for i in side['positions']})
    argv.extend(['-Xlinker', '-Map', '-Xlinker', str(link_map)])
    if side['machine'] == 243:
        argv.append('-Wl,--no-relax')
    run_command(argv, side['link']['directory'], side['env'], root / 'link', timeout)
    final = d.parse(exe.read_bytes(), readonly=True)
    if (final['machine'] != side['machine'] or final['elfType'] not in (2, 3)
            or any(n.startswith('libgmp.so') for n in final['needed'])):
        raise ValueError('STATIC_REBUILT_TEST_INTERFACE_INVALID')
    archive_ref = d.snapshot(archive)
    audit = member_contributions(archive_ref, archive_raw, link_map.read_text(), side['link']['directory'], final)
    attributed = {s['finalSymbol']['name'] for row in audit['observedMemberSelections']
                  if row['memberName'] == name and row['memberDigest'] == expected[index][1]
                  and row['inputSection']['flags'] & 4
                  for s in row['attributedDefinitions'] if s['finalSymbol']['type'] == 2}
    if not set(expected_symbols) <= attributed:
        raise ValueError('STATIC_REBUILT_MEMBER_CODE_ATTRIBUTION_MISSING')
    d.verify_snapshots([inp, compile['compiler'], *side['refs']])
    return {'input': inp, 'object': d.snapshot(obj), 'archive': archive_ref,
            'map': d.snapshot(link_map), 'executable': d.snapshot(exe), 'attributedFunctions': sorted(attributed),
            'buildCommands': [d.snapshot(root / stage / 'execution.json')
                              for stage in ('compile', 'replace-member', 'index-archive', 'link')]}


def check_context_binding(row, context, origin, sides):
    src, dst = sides
    if row['occurrenceIdentities'] != origin['occurrenceIdentities']:
        raise ValueError('STATIC_EXECUTION_OCCURRENCE_ROSTER_MISMATCH')
    proven = match_context(origin, src['producers'], dst['producers'], src['functions'], dst['functions'],
                           src.get('staging'))
    if any(row.get(key) != value for key, value in proven.items()) or proven['status'] != 'static_paired_link_evidence_verified':
        raise ValueError('STATIC_EXECUTION_QUALIFICATION_REDERIVATION_MISMATCH')
    bundle = context['bindingBundle']
    d.verify_snapshot(bundle)
    value = d.read(bundle['path'])
    receipt = d.read(value['nativeInputReceiptPath'])
    if (receipt['context']['contextIdentity'] != row['contextIdentity']
            or receipt['context']['originalAction']['actionIdentity'] != origin['compileActionIdentity']):
        raise ValueError('STATIC_EXECUTION_TRANSLATION_CONTEXT_MISMATCH')
    return bundle


def build_from_translation(row, origin, sides, run, root, timeout):
    src, dst = sides
    prepared = d.read(run['input']['path'])
    translation = d.read(run['translation']['path'])
    staged = Path(run['translation']['path']).parent / 'candidate-staging/input.i'
    manifest = d.read(translation['candidateManifest']['path'])
    expected_target = unique(sorted({e['afterFileDigest'] for e in manifest['edits']
                                    if e['relativePath'] == 'input.i'}), 'STATIC_TRANSLATED_INPUT_NOT_UNIQUE')
    if d.digest(staged) != expected_target:
        raise ValueError('STATIC_TRANSLATED_INPUT_CHANGED')
    source_input = Path(prepared['source']['path'])
    d.verify_snapshot(prepared['source'])
    built_source = rebuild(src, row['sourceMember'], origin['compileActionIdentity'], source_input,
                           row['matchedFunctions'], root / 'source', timeout)
    built_target = rebuild(dst, row['targetMember'], row['targetCompileActionIdentity'], staged,
                           row['matchedFunctions'], root / 'target', timeout)
    return built_source, built_target


def execute_context(row, context, origin, sides, args, root):
    src, dst = sides
    bundle = check_context_binding(row, context, origin, sides)
    root.mkdir()
    run = original.run(bundle['path'], root / 'translation', ghidra_install_dir=args.ghidra_install_dir,
                       timeout=args.timeout_seconds)
    built_source, built_target = build_from_translation(row, origin, sides, run, root, args.timeout_seconds)
    result = {'translationRun': d.snapshot(root / 'translation/result.json'),
              'source': built_source, 'target': built_target,
              'status': 'static_translated_and_relinked',
              'assessment': 'captured_configuration_build_and_member_attribution',
              'formalL0L3Performed': False}
    if args.qemu:
        case, = project.gmp_cases([42], 20)
        observations = []
        for label, side, built, prefix in (
                ('source', src, built_source, [str(resolve_executable(args.qemu)), '-L',
                                               str(args.runtime_prefix.resolve(strict=True))]),
                ('target', dst, built_target, [])):
            directory = root / ('run-' + label)
            argv = [*prefix, built['executable']['path'], *case['arguments']]
            status, error = project.command(argv, side['link']['directory'],
                                            {**side['env'], **case['environmentOverrides']},
                                            directory, args.timeout_seconds)
            observations.append({'side': label, 'returnCode': status, 'failureReason': error,
                                 'stdout': d.snapshot(directory / 'stdout.log'),
                                 'stderr': d.snapshot(directory / 'stderr.log')})
        source, target = observations
        matches = (not any(x['failureReason'] for x in observations)
                   and source['returnCode'] == target['returnCode'] == 0
                   and all(source[k]['digest'] == target[k]['digest'] for k in ('stdout', 'stderr')))
        result['finiteExecutionTrial'] = {'case': case, 'observations': observations,
                                          'consistent': matches, 'fragmentCoverageVerified': False}
        if not matches:
            result['status'] = 'static_trial_execution_inconsistent_or_incomplete'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('qualification', 'campaign', 'archive-origins', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--ghidra-install-dir')
    parser.add_argument('--qemu', help='Run the rebuilt RV64 baseline using this QEMU executable')
    parser.add_argument('--runtime-prefix', type=Path, help='Matching RV64 user-mode sysroot')
    parser.add_argument('--context', action='append', default=[])
    parser.add_argument('--limit-contexts', type=int, default=1)
    parser.add_argument('--timeout-seconds', type=int, default=600)
    args = parser.parse_args()
    if args.limit_contexts < 1 or not 1 <= args.timeout_seconds <= 86400:
        parser.error('positive context limit and timeout in 1..86400 required')
    if bool(args.qemu) != bool(args.runtime_prefix):
        parser.error('--qemu and --runtime-prefix must be supplied together')
    try:
        qualification = checked_receipt(args.qualification, identity_key='qualificationIdentity', schema=STATIC)
        campaign = checked_receipt(args.campaign, identity_key='qualificationIdentity', schema=CAMPAIGN)
        origins = checked_receipt(args.archive_origins, identity_key='reconciliationIdentity', schema=ORIGINS)
        if (campaign['qualificationIdentity'] != origins['qualificationIdentity']
                or qualification['archiveOriginIdentity'] != origins['reconciliationIdentity']):
            raise ValueError('STATIC_EXECUTION_QUALIFICATION_ROSTER_MISMATCH')
        contexts = {row['contextIdentity']: row for row in campaign['contexts']}
        origin_by_context = {row['contextIdentity']: row for row in origins['contexts']}
        selected = [row for row in qualification['contexts']
                    if row['status'] == 'static_paired_link_evidence_verified'
                    and (not args.context or row['contextIdentity'] in args.context)]
        if not selected or set(args.context) - {r['contextIdentity'] for r in selected}:
            raise ValueError('STATIC_EXECUTION_QUALIFIED_CONTEXT_REQUIRED')
        output = args.output.absolute()
        output.mkdir()
        staging = qualification.get('stagingEvidence')
        src = (profile(qualification['source'], 243, origins=origins, staging_evidence=staging)
               if staging else profile(qualification['source'], 243))
        target_staging = qualification.get('targetStagingEvidence')
        dst = (profile(qualification['target'], 62, target_staging=target_staging)
               if target_staging else profile(qualification['target'], 62))
        sides = (src, dst)
        rows = []
        for i, row in enumerate(selected[:args.limit_contexts], 1):
            context_id = row['contextIdentity']
            print(f'Static translation/deployment context {i}: {context_id}', flush=True)
            try:
                result = execute_context(row, contexts[context_id], origin_by_context[context_id], sides,
                                         args, output / f'context-{i:03}')
            except EVIDENCE_ERRORS + (StageFailure,) as exc:
                result = {'status': 'static_execution_blocked', 'detail': str(exc)}
            rows.append(dict(result, contextIdentity=context_id, occurrenceIdentities=row['occurrenceIdentities']))
        counts = Counter()
        for row in rows:
            counts[row['status']] += len(row['occurrenceIdentities'])
        body = {'schemaVersion': SCHEMA, 'qualification': d.snapshot(args.qualification),
                'contextCount': len(rows), 'occurrenceStatusCounts': dict(counts),
                'contexts': rows, 'semanticApproval': False, 'formalL0L3Performed': False}
        report = d.seal(body, 'executionIdentity')
        path = output / 'execution.json'
        publish_checked(path, report, lambda p: checked_receipt(p, identity_key='executionIdentity', schema=SCHEMA))
        print(json.dumps(body['occurrenceStatusCounts']))
        print(path)
        return 3 if any(key != 'static_translated_and_relinked' for key in counts) else 0
    except EVIDENCE_ERRORS + (StageFailure,) as exc:
        print(f'GMP static execution error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
