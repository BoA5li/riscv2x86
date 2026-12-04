#!/usr/bin/env python3
"""One-command captured-project translation and ORIGINAL evaluation."""
import argparse
import json
from pathlib import Path
import shutil
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'pytools'))
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import native_original_evaluation as evaluation
from riscv2x86_py import native_project_campaign as campaign
from riscv2x86_py import native_project_diagnostic as diagnostic
from riscv2x86_py.verification_session import session
from riscv2x86_py import project_evidence_ledger as ledger
from riscv2x86_py import native_original_api as original_api
from riscv2x86_py import native_api_campaign as api_campaign
from riscv2x86_py import native_api_corpus as api_corpus
from riscv2x86_py import native_api_assessment as api_assessment
from riscv2x86_py import native_project_inventory as instance_inventory
from riscv2x86_py import native_project_corpus as project_corpus


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    run = sub.add_parser('run')
    run.add_argument('--mode', choices=('formal', 'diagnostic'), default='formal')
    run.add_argument('--diagnostic-case-indices', help='comma-separated indices; diagnostic default is explicitly [0]')
    run.add_argument('--bundle', required=True)
    plan = run.add_mutually_exclusive_group(required=True)
    plan.add_argument('--target-plan'); plan.add_argument('--target-inputs')
    run.add_argument('--source-records', action='append', default=[])
    run.add_argument('--source-baseline-inputs'); run.add_argument('--source-entry-inputs')
    run.add_argument('--source-entry-action')
    run.add_argument('--qemu', default=shutil.which('qemu-riscv64'))
    run.add_argument('--runtime-prefix', required=True)
    cases = run.add_mutually_exclusive_group(required=True)
    cases.add_argument('--cases'); cases.add_argument('--gmp-seeds')
    run.add_argument('--repetitions', type=int, default=10)
    run.add_argument('--ghidra-install-dir'); run.add_argument('--timeout-seconds', type=int, default=600)
    run.add_argument('--stop-after', metavar='STAGE'); run.add_argument('--output', required=True); run.add_argument('--resume', action='store_true')
    resume = sub.add_parser('resume'); resume.add_argument('--output', required=True)
    formal = sub.add_parser('formal'); formal.add_argument('--output', required=True)
    build = sub.add_parser('build-side'); build.add_argument('--spec', required=True)
    build.add_argument('--side', choices=('source', 'target'), required=True)
    build.add_argument('--input', required=True); build.add_argument('--output', required=True)
    fragments = sub.add_parser('fragment-l1', help='observe both sides of checked project L1 cases')
    fragment_input = fragments.add_mutually_exclusive_group(required=True)
    fragment_input.add_argument('--evaluation')
    fragment_input.add_argument('--corpus-progress')
    fragments.add_argument('--output', required=True)
    fragments.add_argument('--api-result', help='checked original API result with one typed case')
    check = sub.add_parser('check'); check.add_argument('--input', required=True)
    timings = sub.add_parser('timings'); timings.add_argument('--input', required=True)
    evidence = sub.add_parser('ledger'); evidence.add_argument('--input', required=True)
    replan = sub.add_parser('replan')
    replan.add_argument('--configuration', required=True, help='historical plan used only as pinned configuration')
    replan.add_argument('--output', required=True)
    replan.add_argument('--stop-after', metavar='STAGE')
    api_inspect = sub.add_parser('api-inspect', help='inspect compiler-bound edited API entry signatures')
    api_run = sub.add_parser('api-run', help='execute a declared finite object domain using original project artifacts')
    api_run.add_argument('--request', required=True)
    api_run.add_argument('--output', required=True)
    api_run.add_argument('--source-build', help='checked original-project-build result.json to reuse')
    api_run.add_argument('--target-build', help='checked original-project-build result.json to reuse')
    api_request = sub.add_parser('api-request', help='bind an existing legal finite domain to compiler declaration authority')
    api_request.add_argument('--domain', required=True)
    api_request.add_argument('--function-ast-path', required=True, help='JSON array from api-inspect')
    api_request.add_argument('--assumption-source', action='append', required=True)
    api_request.add_argument('--output', required=True)
    api_full = sub.add_parser('api-campaign', help='resume original translation, finite API execution and independent checks')
    api_full.add_argument('--configuration', required=True)
    api_full.add_argument('--domain', required=True)
    api_full.add_argument('--function-ast-path', required=True)
    api_full.add_argument('--assumption-source', action='append', required=True)
    api_full.add_argument('--output', required=True)
    api_full.add_argument('--resume', action='store_true')
    api_full.add_argument('--stop-after', choices=('preflight',))
    api_replay = sub.add_parser('api-replay', help='rerun old campaign inputs under the current verifier in a fresh output')
    api_replay.add_argument('--previous-result', required=True)
    api_replay.add_argument('--output', required=True)
    api_replay.add_argument('--stop-after', choices=('preflight',))
    api_batch = sub.add_parser('api-corpus', help='bounded original API tasks with checked source-exclusion preflight')
    api_batch.add_argument('--manifest', required=True)
    api_batch.add_argument('--output', required=True)
    api_batch.add_argument('--max-tasks', type=int, default=1)
    api_batch.add_argument('--resume', action='store_true')
    api_batch.add_argument('--retry-blocked', action='store_true')
    api_batch.add_argument('--evaluate', action='store_true', help='invoke original formal evaluation for every task')
    api_assess = sub.add_parser('api-assess', help='run original formal project evaluation after checked API preflight')
    api_assess.add_argument('--preflight', required=True)
    api_assess.add_argument('--campaign-result')
    api_assess.add_argument('--complete-api', action='store_true', help='finish the same original API task when runtime is required')
    api_assess.add_argument('--output', required=True)
    api_assess.add_argument('--resume', action='store_true')
    api_assess.add_argument('--l1-function-contracts', help='explicit compiler-bound L1 object entry contracts; never inferred from finite cases')
    api_assess.add_argument('--l3-registry', help='existing seed L3 capability-registry descriptor; environment must match the checked project')
    api_inventory = sub.add_parser('api-inventory', help='inventory all findings in registered checked project contexts')
    api_inventory.add_argument('--preflight', action='append', required=True)
    api_inventory.add_argument('--output', required=True)
    api_tasks = sub.add_parser('api-tasks', help='build original executable corpus tasks from checked registered preflights')
    api_tasks.add_argument('--inventory', required=True)
    api_tasks.add_argument('--output', required=True)
    project_manifest = sub.add_parser('project-corpus-manifest', help='register captured project configurations without requiring finite API contracts')
    project_origin = project_manifest.add_mutually_exclusive_group(required=True)
    project_origin.add_argument('--configuration', action='append')
    project_origin.add_argument('--review-index', help='verified artifact index used only to discover captured configurations')
    project_manifest.add_argument('--corpus-id', required=True)
    project_manifest.add_argument('--api-manifest')
    project_manifest.add_argument('--output', required=True)
    project_batch = sub.add_parser('project-corpus', help='run original discovery, all declared project cases, formal evaluation and optional typed API tasks')
    project_batch.add_argument('--audit-results',action='store_true',help='optionally replay the full published result after acquisition')
    project_batch.add_argument('--manifest', required=True)
    project_batch.add_argument('--output', required=True)
    project_batch.add_argument('--max-contexts', type=int)
    project_batch.add_argument('--resume', action='store_true')
    api_eval = sub.add_parser('api-evaluation-request', help='connect a checked typed entry to the original requirement-driven L2 registry')
    api_eval.add_argument('--l2-result', required=True)
    api_eval.add_argument('--output', required=True)
    for command in (api_inspect, api_run, api_request):
        origin = command.add_mutually_exclusive_group(required=True)
        origin.add_argument('--spec', help='checked original-project-evaluation contract')
        origin.add_argument('--progress', help='checked diagnostic progress; discover project and reuse existing builds')
    for command in (run, resume, formal, build, check, timings, evidence, replan, api_inspect, api_run, api_request, api_full, api_replay, api_eval, api_batch, api_assess, api_inventory, api_tasks, project_manifest, project_batch, fragments):
        command.add_argument('--profile-output', help='new diagnostic JSON file outside the evidence output directory')
        command.add_argument('--verification-cache-mib', type=int, default=256,
                             help='operation-local pure-derivation budget; 0 disables reuse')
    args = parser.parse_args(argv)
    if not 0 <= args.verification_cache_mib <= 1024:
        parser.error('--verification-cache-mib must be between 0 and 1024')
    profile = Path(args.profile_output).resolve() if args.profile_output else None
    if profile is not None:
        if profile.exists() or profile.is_symlink() or not profile.parent.is_dir():
            parser.error('--profile-output must name a new file in an existing directory')
        output = getattr(args, 'output', None)
        if output and profile.is_relative_to(Path(output).resolve()):
            parser.error('--profile-output must be outside the evidence output directory')
        if getattr(args, 'input', None) and profile.is_relative_to(Path(args.input).resolve().parent):
            parser.error('--profile-output must be outside the checked evidence directory')
    with session(args.verification_cache_mib * 1024 * 1024) as verification:
        result = execute(args)
    if profile is not None:
        try:
            with profile.open('x', encoding='utf-8') as stream:
                json.dump(verification.profile(), stream, indent=2)
                stream.write('\n')
        except Exception as exc:
            print(json.dumps({'error': 'PROFILE_PUBLICATION_FAILED', 'detail': str(exc)}), file=sys.stderr)
            return 2
    return result


def execute(args):
    try:
        if args.operation == 'project-corpus-manifest':
            configurations = (project_corpus.configurations_from_index(args.review_index)
                              if args.review_index else args.configuration)
            value = project_corpus.create_manifest(configurations, args.output,
                corpus_id=args.corpus_id, api_manifest=args.api_manifest,
                review_index=args.review_index)
            print(json.dumps(value)); return 0
        if args.operation == 'project-corpus':
            value = project_corpus.execute(args.manifest, args.output,
                max_contexts=args.max_contexts, resume=args.resume)
            if args.audit_results:
                value=project_corpus.check(Path(args.output)/'progress.json')
            print(json.dumps(value))
            # Completion/accounting is not semantic acceptance.
            return 1 if value['workflowAccounted'] else 3
        if args.operation == 'api-evaluation-request':
            from riscv2x86_py import native_project_l2 as typed_l2
            typed_l2.check(args.l2_result)
            refs = project.d.read(Path(args.l2_result).resolve().parent / 'inputs.json')
            api_refs = project.d.read(Path(refs['apiResult']['path']).parent / 'inputs.json')
            path = project.request(api_refs['spec']['path'], args.output,
                refs['applicability']['path'], api_l2_result=args.l2_result)
            print(json.dumps({'request': str(path), 'semanticApproval': False})); return 0
        if args.operation == 'api-tasks':
            from riscv2x86_py import native_inventory_tasks
            print(json.dumps(native_inventory_tasks.acquire(args.inventory, args.output))); return 0
        if args.operation == 'api-inventory':
            print(json.dumps(instance_inventory.acquire(args.preflight, args.output))); return 0
        if args.operation == 'api-assess':
            if args.complete_api:
                if args.campaign_result: raise ValueError('API_ASSESS_EXPLICIT_OR_AUTOMATIC_RUNTIME_REQUIRED')
                value = api_assessment.complete(args.preflight, args.output, resume=args.resume, l3_registry=args.l3_registry, l1_function_contracts=args.l1_function_contracts)
            else:
                value = api_assessment.acquire(args.preflight, args.output,
                    campaign_path=args.campaign_result, resume=args.resume, l3_registry=args.l3_registry, l1_function_contracts=args.l1_function_contracts)
            print(json.dumps(value))
            return 0 if value['evaluationStatus'] == 'verified' else 1
        if args.operation == 'api-corpus':
            value = api_corpus.execute(args.manifest, args.output, max_tasks=args.max_tasks,
                                       resume=args.resume, retry_blocked=args.retry_blocked, evaluate=args.evaluate)
            print(json.dumps(value))
            return 1 if value['allTasksAccounted'] else 3
        if args.operation == 'api-replay':
            value = api_campaign.replay(args.previous_result, args.output, stop_after=args.stop_after)
            print(json.dumps(value))
            if args.stop_after == 'preflight': return 1
            return 0 if value['linkAttributedObservationStatus'] == 'observed-agreement' else 1
        if args.operation == 'api-campaign':
            value = api_campaign.execute(args.configuration, args.domain, json.loads(args.function_ast_path),
                                         args.assumption_source, args.output, resume=args.resume,
                                         stop_after=args.stop_after)
            print(json.dumps(value))
            if args.stop_after == 'preflight': return 1
            return 0 if value['linkAttributedObservationStatus'] == 'observed-agreement' else 1
        if args.operation == 'api-request':
            spec = original_api.from_progress(args.progress)[0] if args.progress else args.spec
            value = original_api.create_request(spec, args.domain, json.loads(args.function_ast_path),
                                                args.assumption_source, args.output)
            print(json.dumps({'schemaVersion': value['schemaVersion'],
                              'functionBindingIdentity': value['functionBindingIdentity'],
                              'caseCount': len(value['domain']['cases']),
                              'semanticApproval': False})); return 0
        if args.operation == 'api-inspect':
            spec = original_api.from_progress(args.progress)[0] if args.progress else args.spec
            print(json.dumps(original_api.inspect(spec))); return 0
        if args.operation == 'api-run':
            spec, builds = original_api.from_progress(args.progress) if args.progress else (args.spec, {})
            builds.update({s: getattr(args, s + '_build') for s in ('source', 'target')
                           if getattr(args, s + '_build')})
            value = original_api.acquire(spec, args.request, args.output, builds=builds)
            print(json.dumps(value))
            return 0 if value['linkAttributedObservationStatus'] == 'observed-agreement' else 1
        if args.operation == 'replan':
            mode, plan, reference = campaign.replan_configuration(args.configuration)
            if mode == 'diagnostic':
                value = diagnostic.execute(plan, args.output, stop_after=args.stop_after)
                print(json.dumps({'configurationSource': reference, **diagnostic.facts(value)}))
                return 2 if value['status'] == 'failed' else 1
            value = campaign.execute(plan, args.output, stop_after=args.stop_after)
            print(json.dumps({'configurationSource': reference, **campaign.facts(value)}))
            return 0 if value['evaluationStatus'] == 'verified' else 1
        if args.operation == 'ledger':
            print(json.dumps(ledger.inspect(args.input))); return 0
        if args.operation == 'formal':
            value = diagnostic.continue_formal(args.output)
            print(json.dumps({'formalProgressPath': str(Path(args.output).resolve() / 'preparation/progress.json'), **campaign.facts(value)}))
            return 0 if value['evaluationStatus'] == 'verified' else 1
        if args.operation == 'timings':
            if project.d.read(args.input).get('schemaVersion') == diagnostic.PROGRESS:
                print(json.dumps(diagnostic.facts(diagnostic.check_progress(args.input)))); return 0
            print(json.dumps(campaign.timing_report(args.input))); return 0
        if args.operation == 'resume':
            if project.d.read(Path(args.output) / 'progress.json').get('schemaVersion') == diagnostic.PROGRESS:
                value = diagnostic.resume_campaign(args.output)
                print(json.dumps(diagnostic.facts(value)))
                return 2 if value['status'] == 'failed' else 1
            value = campaign.resume_campaign(args.output)
            print(json.dumps({'progressPath': str(Path(args.output).resolve() / 'progress.json'),
                              **campaign.facts(value)}))
            return 0 if value['evaluationStatus'] == 'verified' else 1
        if args.operation == 'check':
            from riscv2x86_py import native_project_l2 as typed_l2
            schema = project.d.read(args.input).get('schemaVersion')
            from riscv2x86_py import program_l1_execution
            if schema == program_l1_execution.SCHEMA:
                print(json.dumps(program_l1_execution.check(args.input))); return 0
            from riscv2x86_py import native_l1_function_proofs
            if schema == native_l1_function_proofs.SCHEMA:
                print(json.dumps(native_l1_function_proofs.check(args.input))); return 0
            from riscv2x86_py import native_inventory_tasks
            if schema == project_corpus.PROGRESS:
                print(json.dumps(project_corpus.check(args.input))); return 0
            if schema == project_corpus.PLAN:
                print(json.dumps(project_corpus.check_plan(args.input))); return 0
            if schema == native_inventory_tasks.SCHEMA:
                print(json.dumps(native_inventory_tasks.check(args.input))); return 0
            if schema == instance_inventory.SCHEMA:
                print(json.dumps(instance_inventory.check(args.input))); return 0
            if schema == api_assessment.RESULT:
                print(json.dumps(api_assessment.check(args.input))); return 0
            if schema in (api_corpus.PROGRESS, api_corpus.EVALUATION_PROGRESS):
                print(json.dumps(api_corpus.check_progress(args.input))); return 0
            if schema == api_campaign.PREFLIGHT:
                print(json.dumps(api_campaign.check_preflight(args.input))); return 0
            if project.d.read(args.input).get('schemaVersion') == typed_l2.SCHEMA:
                print(json.dumps(typed_l2.check(args.input))); return 0
            if project.d.read(args.input).get('schemaVersion') == api_campaign.RESULT:
                print(json.dumps(api_campaign.check(args.input))); return 0
            if project.d.read(args.input).get('schemaVersion') == original_api.SCHEMA:
                print(json.dumps(original_api.check(args.input))); return 0
            if project.d.read(args.input).get('schemaVersion') == diagnostic.PROGRESS:
                print(json.dumps(diagnostic.facts(diagnostic.check_progress(args.input)))); return 0
            if project.d.read(args.input).get('schemaVersion') == campaign.PROGRESS:
                value = campaign.check_progress(args.input)
                print(json.dumps(campaign.facts(value))); return 0
            from riscv2x86_py import project_l1_fragments
            if schema == project_l1_fragments.SCHEMA:
                print(json.dumps(project_l1_fragments.check(args.input))); return 0
            value = evaluation.check(args.input)
            print(json.dumps(value['facts'])); return 0
        if args.operation == 'fragment-l1':
            from riscv2x86_py import project_l1_fragments
            if args.corpus_progress:
                if args.api_result:
                    raise ValueError('FRAGMENT_L1_API_RESULT_REQUIRES_SINGLE_EVALUATION')
                value = project_l1_fragments.acquire_corpus(args.corpus_progress, args.output)
                statuses = {status for context in value['contexts']
                            for status in context.get('instanceStatuses', ['inconclusive'])}
                if any(not context.get('instanceStatuses') for context in value['contexts']):
                    statuses.add('inconclusive')
            else:
                value = project_l1_fragments.acquire(args.evaluation, args.output, api_result=args.api_result)
                statuses = {row['status'] for row in value['instances']}
            print(json.dumps(value))
            return 1 if 'failed' in statuses else 0 if statuses == {'verified'} else 3
        if args.operation == 'build-side':
            value = project.build_side(args.spec, args.side, args.input, args.output)
            print(json.dumps(value)); return 0
        if not args.qemu: raise ValueError('PROJECT_QEMU_REQUIRED')
        records = list(args.source_records)
        if args.source_baseline_inputs:
            records += [r['path'] for r in project.d.read(args.source_baseline_inputs)['records']]
        if args.source_entry_inputs:
            records.append(project.d.read(args.source_entry_inputs)['recordsPath'])
        if not records: raise ValueError('PROJECT_SOURCE_BUILD_RECORDS_REQUIRED')
        plan = args.target_plan or project.d.read(args.target_inputs)['inspectedPlanPath']
        cases = (project.d.read(args.cases) if args.cases else
                 project.gmp_cases([int(s) for s in args.gmp_seeds.split(',')], args.repetitions))
        project.validate_cases(cases)
        frozen = campaign.make_plan(args.bundle, plan, records, qemu=args.qemu,
                    runtime_prefix=args.runtime_prefix, cases=cases,
                    source_entry_action=args.source_entry_action, ghidra_install_dir=args.ghidra_install_dir,
                    timeout=args.timeout_seconds)
        if args.mode == 'diagnostic':
            indices = None if args.diagnostic_case_indices is None else [int(v) for v in args.diagnostic_case_indices.split(',')]
            plan = diagnostic.make_plan(frozen, indices)
            value = diagnostic.execute(plan, args.output, resume=args.resume, stop_after=args.stop_after)
            print(json.dumps({'progressPath': str(Path(args.output).resolve() / 'progress.json'), **diagnostic.facts(value)}))
            return 2 if value['status'] == 'failed' else 1
        if args.diagnostic_case_indices is not None: raise ValueError('FORMAL_CASE_SELECTION_NOT_ALLOWED')
        value = campaign.execute(frozen, args.output, resume=args.resume, stop_after=args.stop_after)
        print(json.dumps({'progressPath': str(Path(args.output).resolve() / 'progress.json'),
                          **campaign.facts(value)}))
        return 0 if value['evaluationStatus'] == 'verified' else 1
    except Exception as exc:
        print(json.dumps({'error': type(exc).__name__, 'detail': str(exc),
                          'semanticApproval': False, 'productionAcceptanceComplete': False}))
        return 2


if __name__ == '__main__': raise SystemExit(main())
