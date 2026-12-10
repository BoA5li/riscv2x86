#!/usr/bin/env python3
"""Evaluate checked GMP archive replacements under a captured static-link profile."""
import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import sys

# Import from the verifier worktree before a qualification helper alters sys.path.
from riscv2x86_py import l2_compiler_interface as interface
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_original_pipeline as original
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import program_l1_execution as finite
from riscv2x86_py.l3_scoped_policy import select
from riscv2x86_py.l3_intent_requirements import classify_l3_requirements
from riscv2x86_py.project_acquisition import StageFailure
from riscv2x86_py.project_tool_resolution import resolve_executable
from riscv2x86_py.translation_artifact_binding import artifacts_from_report
from riscv2x86_py.translation_attempt import load_translation_attempt_archive
from riscv2x86_py.translation_validation import ProgramArtifact, ValidationLevel
from riscv2x86_py.verification_session import session

from execute_gmp_static import build_from_translation, check_context_binding, profile
from plan_gmp_static_followup import qualification_test_name
from prepare_gmp_evaluation import PLAN, RUN, context_result, frozen_input, index
from qualify_gmp_campaign import EVIDENCE_ERRORS, SCHEMA as CAMPAIGN
from qualify_gmp_static import SCHEMA as QUALIFICATION, VERIFIED
from reconcile_gmp_archive_members import SCHEMA as ORIGINS

SCHEMA = 'riscv2x86.gmp-static-layer-batch.v1'
LEVELS = ('L0', 'L1', 'L2', 'L3')
L0_POLICY = 'captured-static-compile-archive-and-link.v1'


def read_reference(ref, schema, identity):
    snapshot, value = frozen_input(ref['path'], schema, identity)
    if snapshot != ref:
        raise ValueError('Static batch reference changed: ' + ref['path'])
    return value


def static_cases(seeds):
    # All captured test names are invoked with their default CLI arguments.
    # Reuse the canonical fixed seed, repetition factor and locale policy.
    return project.validate_cases([dict(case, arguments=[]) for case in project.gmp_cases(seeds, 1)])


def qualification(task, static_instances, origin, origins, cache):
    # Pick the first qualification in frozen roster order before any build.
    refs = static_instances[0]['qualifications']
    if not refs or any(row['qualifications'] != refs for row in static_instances):
        raise ValueError('Static context must share one frozen qualification order')
    ref = refs[0]
    path = ref['path']
    if path not in cache:
        value = read_reference(ref, QUALIFICATION, 'qualificationIdentity')
        if (value['archiveOriginIdentity'] != origins['reconciliationIdentity']
                or value['source']['archiveInventoryIdentity'] != origins['archiveInventoryIdentity']
                or value['source']['testSourceDigests'] != value['target']['testSourceDigests']):
            raise ValueError('Static qualification archive or paired test signature mismatch')
        name = qualification_test_name(value)
        src = profile(value['source'], 243, origins=origins, staging_evidence=value.get('stagingEvidence'))
        dst = profile(value['target'], 62, target_staging=value.get('targetStagingEvidence'))
        cache[path] = (ref, name, index(value['contexts'], lambda row: row['contextIdentity']), (src, dst))
    pinned, name, rows, sides = cache[path]
    current = rows[task['contextIdentity']]
    admitted = {row['occurrenceIdentity'] for row in static_instances}
    if (pinned != ref or current['status'] != VERIFIED
            or current['occurrenceIdentities'] != origin['occurrenceIdentities']
            or not admitted <= set(current['occurrenceIdentities'])):
        raise ValueError('Static qualification differs from frozen candidate roster')
    return ref, name, current, sides


def snapshots(builds):
    return [ref for row in builds.values()
            for ref in [*(row[k] for k in ('input', 'object', 'archive', 'map', 'executable')),
                        *row.get('buildCommands', [])]]


def program_observation(sides, builds, cases, qemu, prefix, output, timeout, identity):
    loaders, programs, profiles = {}, {}, {}
    for label, side in zip(('source', 'target'), sides, strict=True):
        executable = builds[label]['executable']
        elf = d.parse(Path(executable['path']).read_bytes())
        interpreter = elf['interpreter']
        if not interpreter or not Path(interpreter).is_absolute():
            return {'status': 'inconclusive', 'reasonCodes': ['STATIC_L1_INTERPRETER_UNAVAILABLE']}
        loader = prefix / interpreter.lstrip('/') if label == 'source' else Path(interpreter)
        loaders[label + 'Loader'] = d.snapshot(loader)
        if d.parse(loader.read_bytes())['machine'] != side['machine']:
            raise ValueError('Static runtime loader machine mismatch')
        profiles[label] = {'entry': side['link'], 'environment': side['env']}
        programs[label] = ProgramArtifact(label, executable['path'], 'executable', executable['digest'])
    spec = {**loaders, 'profiles': profiles, 'cases': cases, 'qemu': qemu, 'runtimePrefix': str(prefix),
            'timeoutSeconds': timeout, 'projectEvaluationIdentity': identity, 'gaps': []}
    source, target = programs['source'], programs['target']
    _, recipe = project.observation_recipe(spec, source, target)
    project.write(output.parent / 'execution-spec.json', spec)
    refs = [*snapshots(builds), qemu, *loaders.values(), *(ref for side in sides for ref in side['refs'])]
    d.verify_snapshots(refs)
    for step in recipe:
        folder = output / step['path']
        folder.parent.mkdir(parents=True, exist_ok=True)
        code, failure = project.command(step['arguments'], step['directory'], step['environment'], folder, timeout)
        if step['path'].startswith('loader-list-'):
            # GMP must be supplied by the rebuilt archive at link time.
            stdout = (folder / 'stdout.log').read_text(errors='replace')
            if code or failure or any('libgmp.so' in line for line in stdout.splitlines()):
                d.verify_snapshots(refs)
                return {'status': 'inconclusive', 'reasonCodes': ['STATIC_L1_LOADER_CHECK_FAILED'],
                        'loaderEvidence': d.snapshot(folder / 'execution.json')}
    observation = project.rederive_observations(spec, source, target, output)
    comparison = finite.assess(spec, observation)
    project.write(output / 'observations.json', observation)
    d.verify_snapshots(refs)
    return {'status': comparison['status'], 'reasonCodes': comparison['reasonCodes'],
            'canonicalInstructionCoverageStatus': 'not_measured', 'comparison': comparison,
            'executionSpec': d.snapshot(output.parent / 'execution-spec.json'),
            'observationFiles': [d.snapshot(p) for p in sorted(output.rglob('*')) if p.is_file()]}


def interface_context(run, builds, root):
    prepared = d.read(run['input']['path'])
    translated = d.read(run['translation']['path'])
    archive = load_translation_attempt_archive(translated['attemptArchive']['path'])
    artifacts = artifacts_from_report(translated['report']['path'], archive)
    report = d.read(translated['report']['path'])
    manifest = classify_l3_requirements(report)
    routing = {row['findingId']: select(row) for row in manifest.requirements}
    findings = index(
        [(i, row) for i, row in enumerate(report['findings']) if row.get('physicalEditBinding')],
        lambda pair: pair[1]['physicalEditBinding']['instanceBindingIdentity'])
    l2 = root / 'interface'
    staged = l2 / 'candidate-staging/input.i'
    staged.parent.mkdir(parents=True)
    shutil.copyfile(builds['target']['input']['path'], staged)
    shutil.copyfile(translated['candidateManifest']['path'], l2 / 'candidate-artifact-manifest.json')
    if d.digest(staged) != builds['target']['input']['digest']:
        raise ValueError('Static L2 input differs from the compiled archive member')
    d.verify_snapshots([translated['candidateManifest'], translated['attemptArchive'], translated['report'],
                        prepared['source'], builds['target']['input']])
    if d.digest(l2 / 'candidate-artifact-manifest.json') != translated['candidateManifest']['digest']:
        raise ValueError('Static L2 candidate manifest changed')
    config = {'reportPath': translated['report']['path'], 'archivePath': translated['attemptArchive']['path'],
              'sourceRoot': str(Path(prepared['source']['path']).parent), 'workDirectory': str(l2)}
    return findings, routing, artifacts, index(archive.attempts, lambda row: row.finding_id), config


def next_layers(instance, context, l1):
    findings, routing, artifacts, attempts, config = context
    number, finding = findings[instance['instanceBindingIdentity']]
    fid = 'finding:' + str(number) + ':' + instance['fragmentId']
    if (finding.get('fragment') or {}).get('id') != instance['fragmentId']:
        raise ValueError('Static L2 fragment identity differs from frozen candidate')
    route = routing[fid]
    l2 = {'status': 'not_run'}
    if l1['status'] == 'verified':
        if fid not in artifacts:
            l2 = {'status': 'inconclusive', 'reasonCodes': ['STATIC_L2_APPROVAL_ARTIFACT_UNAVAILABLE']}
        else:
            validate = interface.factory(dict(config, findingId=fid, attemptId=attempts[fid].artifact_id))
            result = validate(level=ValidationLevel.L2, translation_artifact=artifacts[fid])
            l2 = {'status': result.status.value, 'evidenceIdentity': result.evidence_identity,
                  'detail': json.loads(result.detail)}
    if route['status'] in ('not_applicable', 'outside_scope'):
        l3 = {'status': 'not_applicable', 'routing': route}
    elif route['status'] == 'inconclusive':
        l3 = {'status': 'applicability_inconclusive', 'routing': route}
    elif l2['status'] != 'verified':
        l3 = {'status': 'not_run', 'routing': route, 'reasonCodes': ['STATIC_L3_PREREQUISITES_NOT_VERIFIED']}
    else:
        l3 = {'status': 'inconclusive', 'routing': route, 'reasonCodes': ['STATIC_L3_PROVIDER_UNAVAILABLE']}
    return l2, l3


def evaluate_context(task, static_instances, record, origin, origins, cache, settings, output, result):
    ref, name, row, sides = qualification(task, static_instances, origin, origins, cache)
    result.update(qualification=ref, testEntry=name)
    bundle = check_context_binding(row, task, origin, sides)
    d.verify_snapshot(record['originalRun'])
    run = original.check_run(record['originalRun']['path'])
    if run['bundle'] != bundle or d.read(run['translation']['path'])['report'] != record['translatedReport']:
        raise ValueError('Static translation run differs from frozen candidate context')
    source, target = build_from_translation(row, origin, sides, run, output, settings['timeoutSeconds'])
    builds = {'source': source, 'target': target}
    result['builds'] = builds
    result['L0'] = {'status': 'verified', 'policy': L0_POLICY, 'evidenceIdentity': d.identity(builds)}
    cases = settings['cases']
    l1 = program_observation(sides, builds, cases, settings['qemu'], Path(settings['runtimePrefix']),
                             output / 'observations', settings['timeoutSeconds'],
                             d.identity({'qualification': ref, 'builds': builds, 'cases': cases}))
    result['L1'] = l1
    context = interface_context(run, builds, output)
    for instance in result['instances']:
        if instance['translationOutcome'] != 'emitted':
            continue
        instance['L0'] = result['L0']
        instance['L1'] = l1
        instance['L2'], instance['L3'] = next_layers(instance, context, l1)
    d.verify_snapshots([ref, record['originalRun'], record['translatedReport'], *snapshots(builds)])


def build_failure(error, output):
    if isinstance(error, StageFailure):
        stage = Path(error.stage)
        if stage.parent == output / 'target':
            execution = stage / 'execution.json'
            if execution.is_file():
                record = d.read(execution)
                if record['returnCode'] > 0 and record['failureReason'] is None:
                    return {'status': 'failed', 'reasonCodes': ['STATIC_L0_TARGET_BUILD_REJECTED'],
                            'evidence': d.snapshot(execution)}
    return {'status': 'inconclusive', 'reasonCodes': ['STATIC_L0_BUILD_EVIDENCE_UNAVAILABLE']}


def evaluate(args):
    plan_ref, plan = frozen_input(args.roster, PLAN, 'rosterIdentity')
    progress_ref, progress = frozen_input(args.translation_progress, RUN, 'translationBatchIdentity')
    if progress['roster'] != plan_ref or progress.get('selectedRoute') != 'static':
        raise ValueError('A static translation batch for this exact frozen roster is required')
    campaign = read_reference(plan['campaign'], CAMPAIGN, 'qualificationIdentity')
    origins = read_reference(plan['archiveOrigins'], ORIGINS, 'reconciliationIdentity')
    if origins['qualificationIdentity'] != campaign['qualificationIdentity']:
        raise ValueError('Static archive origin campaign mismatch')
    source_contexts = index(campaign['contexts'], lambda row: row['contextIdentity'])
    origin_contexts = index(origins['contexts'], lambda row: row['contextIdentity'])
    translations = index(progress['contexts'], lambda row: row['task']['contextIdentity'])
    static_tasks = [(task, [i for i in task['instances'] if i['route'] == 'static']) for task in plan['contexts']]
    static_tasks = [(task, instances) for task, instances in static_tasks if instances]
    if sum(len(instances) for _, instances in static_tasks) != plan['readyCounts']['static']:
        raise ValueError('Static roster count mismatch')
    settings = {'roster': plan_ref, 'translationProgress': progress_ref, 'cases': static_cases(args.seed),
                'qemu': d.snapshot(resolve_executable(args.qemu)),
                'runtimePrefix': str(args.runtime_prefix.resolve(strict=True)), 'timeoutSeconds': args.timeout_seconds}
    root = args.output.resolve()
    root.mkdir()
    cache = {}
    results = []
    for n, (task, instances) in enumerate(static_tasks, 1):
        cid = task['contextIdentity']
        row = {'contextIdentity': cid, 'status': 'translation_not_scheduled', 'instances': [
            {**i, 'translationOutcome': 'not_scheduled', **{level: {'status': 'not_run'} for level in LEVELS}}
            for i in instances]}
        record = translations.get(cid)
        if record is not None:
            if task['bindingBundle'] != source_contexts[cid]['bindingBundle']:
                raise ValueError('Static campaign context differs from frozen roster')
            if record != context_result(task, record['translatedReport'], record['originalRun'], record['failure']):
                raise ValueError('Static translation checkpoint differs from frozen roster')
            by_occurrence = index(record['instances'], lambda i: i['occurrenceIdentity'])
            for i in row['instances']:
                original_row = by_occurrence[i['occurrenceIdentity']]
                i.update(fragmentId=original_row['fragmentId'], translationOutcome=original_row['translationOutcome'])
            if not record['originalRun']:
                row.update(status='translation_blocked', failure=record['failure'])
            else:
                print(f'GMP static assessment {n}/{len(static_tasks)} {cid}', flush=True)
                output = root / f'context-{n:04d}'
                output.mkdir()
                try:
                    with session():
                        evaluate_context(task, instances, record, origin_contexts[cid], origins, cache,
                                         settings, output, row)
                    row['status'] = 'evaluation_recorded'
                except (*EVIDENCE_ERRORS, StageFailure) as exc:
                    row.update(status='evaluation_blocked', failure={'type': type(exc).__name__, 'detail': str(exc)})
                    for instance in row['instances']:
                        if instance['translationOutcome'] == 'emitted':
                            for level in ('L0', 'L1'):
                                instance[level] = row.get(level, instance[level])
                    if 'L0' not in row:
                        for instance in row['instances']:
                            if instance['translationOutcome'] == 'emitted':
                                    instance['L0'] = build_failure(exc, output)
                project.write(output / 'result.json', d.seal(row, 'contextResultIdentity'))
        results.append(row)
    rows = [instance for row in results for instance in row['instances']]
    d.verify_snapshots([plan_ref, progress_ref, plan['campaign'], plan['archiveOrigins'],
                        plan['staticCoverage'], settings['qemu']])
    result = d.seal({'schemaVersion': SCHEMA, 'settings': settings, 'candidateCount': len(rows),
                     'contextStatusCounts': dict(Counter(row['status'] for row in results)),
                     'translationOutcomeCounts': dict(Counter(row['translationOutcome'] for row in rows)),
                     'layerStatusCounts': {level: dict(Counter(row[level]['status'] for row in rows)) for level in LEVELS},
                     'l0Policy': L0_POLICY, 'semanticApproval': False, 'contexts': results}, 'batchResultIdentity')
    path = root / 'progress.json'
    project.write(path, result)
    return path, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('roster', 'translation-progress', 'runtime-prefix', 'output'):
        parser.add_argument('--' + flag, type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--seed', type=int, required=True, action='append')
    parser.add_argument('--timeout-seconds', type=int, default=600)
    args = parser.parse_args()
    if not 1 <= args.timeout_seconds <= 86400:
        parser.error('--timeout-seconds must be in 1..86400')
    try:
        with session():
            path, report = evaluate(args)
    except (*EVIDENCE_ERRORS, StageFailure) as exc:
        print(f'GMP static batch error: {exc}', file=sys.stderr)
        return 2
    print(json.dumps({k: report[k] for k in ('candidateCount', 'contextStatusCounts',
                                           'translationOutcomeCounts', 'layerStatusCounts')}))
    print(path)
    return 3 if report['contextStatusCounts'].get('evaluation_blocked') else 0


if __name__ == '__main__':
    raise SystemExit(main())
