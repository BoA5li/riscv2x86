"""Execute ORIGINAL evaluation of an independently checked original candidate.

This adapter owns no translation rules, validators, or approval algorithm.
Its summaries are attributed observations of original results, not ABI/object
proofs. Record checking does not rerun external tools or certify their semantics.
"""
import json
from pathlib import Path

from . import native_captured_deployment as d
from . import native_original_pipeline as route
from . import evaluation as original
from .native_external_providers import checked
from .native_verifier_manifest import current, compare
from .project_acquisition import Runner, publish_checked
from .translation_validation import (load_validation_plan, load_target_environment,
                                    translation_validation_result_from_dict)
from .validation_status import ValidationStatus

SCHEMA = 'riscv2x86.native-original-evaluation.v1'


def contracts(request_path):
    """Freeze explicit top-level contracts. Nested runtime evidence is checked
    by its original provider, not guessed from names of strings in a template.
    Require absolute paths so running/resuming in another cwd is unambiguous.
    """
    if not request_path or not Path(request_path).is_file():
        raise ValueError('ORIGINAL_EVALUATION_REQUEST_REGULAR_FILE_REQUIRED')
    request = original.load_evaluation_request(request_path)
    refs = {}
    for key, path in (('validationPlan', request.validation_plan),
                      ('targetEnvironment', request.target_environment)):
        if not Path(path).is_absolute():
            raise ValueError('ORIGINAL_EVALUATION_ABSOLUTE_CONTRACT_PATH_REQUIRED:' + key)
        refs[key] = d.snapshot(path)
    plan = load_validation_plan(request.validation_plan)
    load_target_environment(request.target_environment)
    # This provider's project specification lives outside the evaluation work
    # tree. Pin it as an input too: hashing retained logs alone cannot detect a
    # later change to its case list, environments or captured build recipes.
    checked_specs = {}; checked_apps = {}
    for level, descriptor in request.runtime_registry_template.get('validators', {}).items():
        if isinstance(descriptor, dict) and descriptor.get('type') == 'requirement-driven':
            config = descriptor['config']
            if 'comparisonContract' in config:
                from .native_project_comparison import validate
                validate(config)
            templates = [p for p in config.get('providers', [])
                         if p.get('validatorType') in ('automatic-l2-operand-differential',
                                                       'automatic-l2-effect-differential')
                         and p.get('config', {}).get('typedProjectEntry') is not None
                         and any('${' in path for path in p['config']['typedProjectEntry'].values())]
            from .native_project_l2 import check_entry_templates
            template_paths = iter(check_entry_templates(templates, config))
            for index, provider in enumerate(config.get('providers', [])):
                if provider.get('validatorType') not in ('automatic-l2-operand-differential',
                                                         'automatic-l2-effect-differential'): continue
                typed = provider.get('config', {}).get('typedProjectEntry')
                if typed is None: continue
                from .native_project_l2_entry import ProjectEntry
                if any('${' in path for path in typed.values()):
                    paths = next(template_paths)
                else:
                    ProjectEntry(provider['config'])  # original checked project ingress
                    paths = typed
                # Pin only schema-defined dependencies; never guess paths by
                # scanning arbitrary strings in an execution template.
                paths = {**paths, 'report': provider['config']['translatedReport'],
                         'requirements': config['requirementManifestPath']}
                for name, path in paths.items():
                    if not Path(path).is_absolute():
                        raise ValueError('ORIGINAL_TYPED_L2_ABSOLUTE_CONTRACT_REQUIRED:' + name)
                    refs[f'typedL2:{level}:{index}:{name}'] = d.snapshot(path)
        if isinstance(descriptor, dict) and descriptor.get('type') == 'original-captured-project':
            from . import native_project_evaluation as project
            path = descriptor['config']['specPath']
            if not Path(path).is_absolute():
                raise ValueError('ORIGINAL_PROJECT_ABSOLUTE_SPEC_PATH_REQUIRED')
            if path not in checked_specs:
                project.check(path); checked_specs[path] = d.snapshot(path)
            d.verify_snapshot(checked_specs[path])
            refs['projectSpec:' + level] = checked_specs[path]
            function_contract = descriptor['config'].get('l1FunctionContracts')
            if function_contract is not None:
                if level != 'L1' or not Path(function_contract['path']).is_absolute():
                    raise ValueError('ORIGINAL_L1_FUNCTION_CONTRACT_ABSOLUTE_PATH_REQUIRED')
                d.verify_snapshot(function_contract)
                refs['l1FunctionContracts'] = function_contract
            api_entry = descriptor['config'].get('l1ApiRequest')
            if api_entry is not None:
                if level != 'L1' or not Path(api_entry['path']).is_absolute():
                    raise ValueError('ORIGINAL_L1_API_ENTRY_ABSOLUTE_PATH_REQUIRED')
                d.verify_snapshot(api_entry); refs['l1ApiRequest'] = api_entry
            app_path = descriptor['config'].get('applicabilityPath')
            if app_path is not None:
                from .native_original_applicability import check as check_applicability
                if not Path(app_path).is_absolute(): raise ValueError('ORIGINAL_APPLICABILITY_ABSOLUTE_PATH_REQUIRED')
                if app_path not in checked_apps:
                    checked_apps[app_path] = (check_applicability(app_path), d.snapshot(app_path))
                app, app_snapshot = checked_apps[app_path]
                d.verify_snapshot(app_snapshot)
                if app['project'] != d.snapshot(path): raise ValueError('ORIGINAL_APPLICABILITY_PROJECT_MISMATCH')
                refs['applicability:' + level] = app_snapshot
    from . import l2_compiler_interface as interface_l2
    if interface_l2.enabled(request):
        descriptor = request.runtime_registry_template['validators']['L2']
        if descriptor != interface_l2.descriptor():
            raise ValueError('ORIGINAL_INTERFACE_L2_DESCRIPTOR_MISMATCH')
        report = Path(request.translated_report)
        manifest = Path(request_path).parent / 'l2-requirements.json'
        if d.read(manifest) != interface_l2.requirements(d.read(report)):
            raise ValueError('ORIGINAL_INTERFACE_L2_REQUIREMENTS_MISMATCH')
        refs['projectCompilerInterfaceRequirements'] = d.snapshot(manifest)
        refs['projectCompilerInterfaceReport'] = d.snapshot(report)
    native_requirements = original._native_l2_requirements(request, Path(request.translated_report))
    if native_requirements is not None:
        config = request.runtime_registry_template['validators']['L2']['config']
        refs['projectL2Requirements'] = d.snapshot(config['requirementManifestPath'])
        refs['projectL2Report'] = d.snapshot(config['semanticProfilePath'])
    return refs, plan


def _inspection_context(run_path, request_path=None):
    """One live original ingress; consumers receive no reusable approval."""
    run = route.check_run(run_path)
    refs = {}
    report = {'originalRunIdentity': run['originalRunIdentity'],
              'originalCandidateRouteComplete': True,
              'evaluationImplementation': 'riscv2x86_py.evaluation.run_evaluation',
              'requestContractAvailable': False, 'requiredLevels': [], 'gaps': [],
              'semanticApproval': False, 'productionAcceptanceComplete': False}
    if request_path is None:
        report['gaps'].append('EXPLICIT_ORIGINAL_EVALUATION_REQUEST_REQUIRED')
    else:
        refs, plan = contracts(request_path)
        bound = route.bound_evaluation_request(run['translation']['path'], request_path)
        if bound.get('validationUnit', 'program') != 'program':
            raise ValueError('ORIGINAL_PROGRAM_EVALUATION_UNIT_REQUIRED')
        validators = bound['runtimeRegistryTemplate'].get('validators', {})
        report.update(requestContractAvailable=True, contractReferences=refs,
                      requiredLevels=[level.value for level in plan.required_levels])
        report['gaps'].extend('ORIGINAL_LAYER_RUNNER_NOT_DECLARED:' + level.value
                              for level in plan.required_levels if level.value not in validators)
        if 'projectL2Requirements' in refs:
            from .native_project_l2 import resolve_requirements
            report['l2ProviderResolution'] = resolve_requirements(
                d.read(refs['projectL2Requirements']['path']),
                d.read(refs['projectL2Report']['path']), validators['L2']['config'])
    report['scope'] = 'request-availability-not-semantic-readiness'
    return report, run, refs


def inspect(run_path, request_path=None):
    """Report acquisition gaps without pretending they are a semantic check."""
    return _inspection_context(run_path, request_path)[0]


def summary(result):
    """Keep profile, attempt, and level distinctions; never synthesize passes."""
    rows = []
    for attempt in result['attempts']:
        validation = attempt.get('validation')
        layers = [] if validation is None else validation['layers']
        if validation is not None:
            translation_validation_result_from_dict(validation)
        assessment = None; machine_inventory = None
        for layer in layers:
            if layer['level'] == 'L1':
                try:
                    detail = json.loads(layer['detail'])
                    assessment = detail.get('obligationAssessment'); machine_inventory = detail.get('machineInventory')
                except (ValueError, TypeError, AttributeError): pass
        interface = {}
        for layer in layers:
            if layer['level'] == 'L2':
                try:
                    detail = json.loads(layer['detail'])
                except (ValueError, TypeError):
                    continue
                from .l2_compiler_interface import RESULT
                if isinstance(detail, dict) and detail.get('schemaVersion') == RESULT:
                    interface['compilerInterface'] = detail
        scoped = {}
        if 'l3ScopeDecision' in attempt:
            scoped['l3ScopeDecision'] = attempt['l3ScopeDecision']
            layer = next((row for row in layers if row['level'] == 'L3'), None)
            if layer is not None:
                try:
                    scoped['l3Result'] = json.loads(layer['detail'])
                except (ValueError, TypeError):
                    scoped['l3Result'] = {'detail': layer['detail']}
        rows.append({**interface, **scoped, 'machineInventory': machine_inventory, 'obligationAssessment': assessment, 'attemptArtifactId': attempt['attemptArtifactId'],
                     'fragmentId': attempt['fragmentId'],
                     'translationOutcome': attempt['translationOutcome'],
                     'status': attempt['status'], 'reasonCodes': attempt['reasonCodes'],
                     'requestedProfile': attempt.get('requestedValidationProfile', ''),
                     'effectiveProfile': attempt.get('effectiveValidationProfile', ''),
                     'layers': [{'level': row['level'], 'status': row['status'],
                                 'evidenceIdentity': row['evidenceIdentity']} for row in layers]})
    return {'evaluationStatus': result['status'], 'reasonCodes': result['reasonCodes'],
            'attempts': rows,
            'sourceBuildReported': any(c['phase'] == 'source-build' for c in result['commands']),
            'targetBuildReported': any(c['phase'] == 'target-build' for c in result['commands']),
            'runtimeLayerReported': any(l['level'] == 'L1' for r in rows for l in r['layers']),
            'scope': 'original-evaluator-results-under-explicit-request',
            'semanticApproval': False, 'productionAcceptanceComplete': False}


def inventory(work):
    """Capture all retained evaluation files, including staged source, resolved
    registries, layer logs, and compiler artifacts. External contracts retain
    their original provider's checks; this is not a provenance proof for them.
    """
    root = Path(work)
    return [d.snapshot(path) for path in sorted(root.rglob('*')) if path.is_file()]


def check_original_result(result, request, work):
    if result.get('schemaVersion') != original.EVALUATION_RESULT_SCHEMA:
        raise ValueError('ORIGINAL_EVALUATION_RESULT_SCHEMA_INVALID')
    body = {k: v for k, v in result.items() if k not in ('evaluationIdentity', 'replayArtifact')}
    if (result['evaluationIdentity'] != original._digest_bytes(original._canonical(body))
            or result['requestIdentity'] != original._request_identity(request)):
        raise ValueError('ORIGINAL_EVALUATION_RESULT_IDENTITY_MISMATCH')
    ValidationStatus(result['status'])
    replay = Path(work) / result['replayArtifact']
    # Never follow an arbitrary result path outside the captured evaluation.
    if not replay.resolve().is_relative_to(Path(work).resolve()):
        raise ValueError('ORIGINAL_EVALUATION_REPLAY_PATH_INVALID')
    record = d.read(replay)
    for key in ('requestIdentity', 'evaluationIdentity', 'commands', 'attempts', 'candidateManifestId'):
        if record[key] != result[key]:
            raise ValueError('ORIGINAL_EVALUATION_REPLAY_MISMATCH:' + key)
    for side in ('source', 'target'):
        artifact = result[side + 'ProgramArtifact']
        if artifact is not None and d.digest(artifact['artifact_path']) != artifact['artifact_digest']:
            raise ValueError('ORIGINAL_EVALUATION_PROGRAM_CHANGED:' + side)
    summary(result)
    check_project_machine_inventory(result, request, work)
    check_typed_l2_records(result, request, work)
    from . import l2_compiler_interface as interface_l2
    if interface_l2.enabled(request):
        check_interface_l2_records(result, request, Path(work))


def check_interface_l2_records(result, request, work):
    """Rederive interface results from the candidate tree without running either binary."""
    from . import l2_compiler_interface as interface
    from .l2_provider_artifacts import raw_result
    from .translation_validation import translation_artifact_from_dict, ValidationLevel
    for attempt in result['attempts']:
        layers = (attempt.get('validation') or {}).get('layers', [])
        for layer in layers:
            if layer['level'] != 'L2':
                continue
            artifact = translation_artifact_from_dict(attempt['translationArtifact'])
            actual = interface.factory({
                'workDirectory': str(work), 'sourceRoot': request.source_root,
                'reportPath': request.translated_report, 'archivePath': request.attempt_archive,
                'findingId': attempt['findingId'], 'attemptId': attempt['attemptArtifactId'],
            })(level=ValidationLevel.L2, translation_artifact=artifact)
            if raw_result(actual) != layer:
                raise ValueError('ORIGINAL_INTERFACE_L2_RESULT_MISMATCH')
    link = result['translationEvaluationLink']
    if link and link != original._translation_evaluation_linkage(request, work, result['attempts']):
        raise ValueError('ORIGINAL_INTERFACE_L2_LINKAGE_MISMATCH')


def check_typed_l2_records(result, request, work):
    """Reproduce typed child results from retained executions, without tools.

    The original provider reader first audits central dimension closure. Child
    configs must then match the actual request, not a resealed invocation index.
    """
    descriptor = request.runtime_registry_template.get('validators', {}).get('L2', {})
    if descriptor.get('type') != 'requirement-driven': return
    providers = descriptor['config']['providers']
    if not any(p.get('config', {}).get('typedProjectEntry') for p in providers): return
    if not any(layer['level'] == 'L2' for attempt in result['attempts']
               for layer in (attempt.get('validation') or {}).get('layers', [])):
        return  # Build/L0/L1 refusal may legitimately have no program artifact.
    for attempt in result['attempts']:
        for layer in (attempt.get('validation') or {}).get('layers', []):
            if layer['level'] == 'L2':
                artifact, config = typed_l2_context(result, request, work, attempt)
                check_typed_l2_layer(layer, artifact, config, work)


def typed_l2_context(result, request, work, attempt):
    """Expand the SAME provider template for formal and scoped acquisition."""
    from .translation_validation import translation_artifact_from_dict
    work = Path(work).resolve()
    variables = {'WORK_DIR': str(work), 'REPLAY_DIR': str(work / 'replay'),
        'SOURCE_PATH': str(Path(request.source_root) / request.source_relative_path),
        'TARGET_PATH': str(work / 'candidate-staging' / request.target_relative_path),
        'TRANSLATED_REPORT': request.translated_report, 'ATTEMPT_ARCHIVE': request.attempt_archive}
    for side in ('source', 'target'):
        program = result[side + 'ProgramArtifact']
        if program is None: raise ValueError('ORIGINAL_TYPED_L2_PROGRAM_ARTIFACT_REQUIRED')
        variables[side.upper() + '_ARTIFACT_PATH'] = program['artifact_path']
        variables[side.upper() + '_ARTIFACT_DIGEST'] = program['artifact_digest']
    artifact = translation_artifact_from_dict(attempt['translationArtifact'])
    variables.update(ATTEMPT_ID=attempt['attemptArtifactId'], FRAGMENT_ID=artifact.fragment_id,
                     TRANSLATION_ID=artifact.identity)
    descriptor = request.runtime_registry_template['validators']['L2']
    config = original._replace(descriptor['config'], variables)
    if 'comparisonContract' in config:
        from .native_project_comparison import validate
        validate(config)
    return artifact, config


def check_typed_l2_layer(layer, artifact, config, work):
    """Read original provider closures and retained executions without tools."""
    from .l2_results import L2FragmentResult
    from .l2_provider_artifacts import read_provider_evidence, raw_result, context_payload
    from .translation_validation import ValidationLevel
    from .l1_differential import ARCHITECTURAL_COMPARISON_POLICY
    work = Path(work).resolve()
    fragment = L2FragmentResult.from_dict(json.loads(layer['detail']))
    if (layer['status'] != fragment.status.value
            or layer['evidenceIdentity'] != fragment.evidence_identity):
        raise ValueError('ORIGINAL_TYPED_L2_LAYER_RESULT_MISMATCH')
    check_typed_l2_plan(fragment, artifact, config)
    if fragment.provider_evidence_index is None:
        if layer['status'] == 'verified': raise ValueError('ORIGINAL_TYPED_L2_INVOCATIONS_REQUIRED')
        return
    records = read_provider_evidence(fragment, case_root=Path(config['resolvedPlanPath']).parent,
                                     translation_artifact=context_payload(artifact))
    for record in records:
        provider = record['providerDefinition']
        matches = [p for p in config['providers'] if p['providerId'] == record['providerId']]
        if len(matches) != 1 or provider != matches[0]:
            raise ValueError('ORIGINAL_TYPED_L2_PROVIDER_REQUEST_MISMATCH')
        if not provider['config'].get('typedProjectEntry'): continue
        for key in ('workDirectory', 'replayDirectory'):
            if not Path(provider['config'][key]).resolve().is_relative_to(work):
                raise ValueError('ORIGINAL_TYPED_L2_REPLAY_PATH_INVALID')
        if provider['validatorType'] == 'automatic-l2-operand-differential':
            from .automatic_l2_operand import build_auto_l2_operand_validator
            runner = build_auto_l2_operand_validator(provider['config'], readback=True)
        elif provider['validatorType'] == 'automatic-l2-effect-differential':
            from .automatic_l2_effect import build_auto_l2_effect_validator
            runner = build_auto_l2_effect_validator(provider['config'], readback=True)
        else: raise ValueError('ORIGINAL_TYPED_L2_READBACK_PROVIDER_UNSUPPORTED')
        fresh = runner(level=ValidationLevel.L2, comparison_policy=ARCHITECTURAL_COMPARISON_POLICY,
            translation_artifact=artifact, l2_provider_id=provider['providerId'])
        if raw_result(fresh) != record['reportedResult']:
            raise ValueError('ORIGINAL_TYPED_L2_EXECUTION_REDERIVATION_MISMATCH')


def check_typed_l2_plan(fragment, artifact, config):
    """Bind the retained dimension set/plan to the CURRENT original request.

    Rehashing a self-consistent invocation index cannot delete a required
    dimension, substitute its requirement, or invent a precondition refusal.
    """
    from .l2_eligibility import load_l2_requirement_manifest
    from .l2_results import L2FragmentResult
    from .native_project_l2 import resolve_requirements
    manifest = load_l2_requirement_manifest(config['requirementManifestPath'])
    rows = [r for r in manifest['requirements'] if r['fragmentId'] == artifact.fragment_id]
    requirement = rows[0] if len(rows) == 1 else None
    missing = requirement is None
    expected_id = '' if missing else requirement['requirementIdentity']
    expected_dimensions = [] if missing else requirement['requiredDimensions']
    if (fragment.fragment_id != artifact.fragment_id or fragment.requirement_identity != expected_id
            or [d.value for d in fragment.required_dimensions] != expected_dimensions):
        raise ValueError('ORIGINAL_TYPED_L2_REQUIREMENT_BINDING_MISMATCH')
    rejection = None
    if missing:
        rejection = ('requirement_ingress', ['l2.requirement.fragment-missing'])
    elif (requirement['semanticProfileIdentity'] and (
            artifact.l2_semantic_profile_identity != requirement['semanticProfileIdentity']
            or artifact.l2_pattern_kind != requirement['patternKind'])):
        rejection = ('profile_binding', ['l2.semantic-profile.binding-mismatch'])
    elif requirement['eligibilityStatus'] != 'eligible':
        rejection = ('requirement_classification', requirement['reasonCodes'] or ['l2.requirement.not-eligible'])
    if rejection is not None:
        expected = L2FragmentResult.reject_precondition(fragment_id=artifact.fragment_id,
            requirement_identity=expected_id, required_dimensions=fragment.required_dimensions,
            reason_codes=rejection[1], failure_stage=rejection[0],
            eligibility_status='missing' if missing else requirement['eligibilityStatus'])
        if fragment != expected:
            raise ValueError('ORIGINAL_TYPED_L2_PRECONDITION_REDERIVATION_MISMATCH')
        return
    if fragment.provider_evidence_index is None:
        raise ValueError('ORIGINAL_TYPED_L2_INVOCATIONS_REQUIRED')
    plans = resolve_requirements(manifest, d.read(config['semanticProfilePath']), config)
    plans = [r['plan'] for r in plans if r['fragmentId'] == artifact.fragment_id]
    if len(plans) != 1 or plans[0] is None:
        raise ValueError('ORIGINAL_TYPED_L2_CURRENT_PLAN_REQUIRED')
    ref = Path(fragment.provider_evidence_index['artifactPath'])
    root = Path(config['resolvedPlanPath']).parent.resolve()
    ref = ref if ref.is_absolute() else root / ref
    if not ref.resolve().is_relative_to(root):
        raise ValueError('ORIGINAL_TYPED_L2_INDEX_PATH_INVALID')
    if d.read(ref)['resolvedPlan'] != plans[0] or d.read(config['resolvedPlanPath']) != plans[0]:
        raise ValueError('ORIGINAL_TYPED_L2_PLAN_REDERIVATION_MISMATCH')


def check_project_machine_inventory(result, request, work):
    """Replay bounded L1 observations AND receipt consumption, not just hashes."""
    descriptor = request.runtime_registry_template.get('validators', {}).get('L1', {})
    if descriptor.get('type') != 'original-captured-project': return
    from . import native_project_evaluation as project
    from .program_validation_obligations import project_assessment
    from .translation_validation import ProgramArtifact
    config = descriptor['config']; spec = project.check(config['specPath'])
    from .l1_process_assessment import POLICY as finite_policy
    app = None
    if config.get('applicabilityPath') and config.get('l1Policy')!=finite_policy:
        from .native_original_applicability import check as check_applicability
        app = check_applicability(config['applicabilityPath'])
        if app['project'] != d.snapshot(config['specPath']):
            raise ValueError('ORIGINAL_APPLICABILITY_PROJECT_MISMATCH')
    for attempt in result['attempts']:
        for layer in (attempt.get('validation') or {}).get('layers', []):
            if layer['level'] != 'L1': continue
            detail = json.loads(layer['detail']); refs = detail.get('projectEvidence')
            if not isinstance(refs, dict) or refs.get('project') != d.snapshot(config['specPath']):
                raise ValueError('ORIGINAL_PROGRAM_SUBCLAIM_REFERENCES_REQUIRED')
            programs = {}
            for side in ('source', 'target'):
                program = result[side + 'ProgramArtifact']
                programs[side] = ProgramArtifact(**program)
                build = d.read(refs['builds'][side]['path'])
                if (build['program']['path'] != program['artifact_path']
                        or build['program']['digest'] != program['artifact_digest']):
                    raise ValueError('ORIGINAL_SUBCLAIM_PROGRAM_MISMATCH')
            directory = Path(config['workDirectory'].replace('${WORK_DIR}', str(work)).replace(
                '${ATTEMPT_ID}', attempt['attemptArtifactId'])).resolve()
            if not directory.is_relative_to(Path(work).resolve()):
                raise ValueError('ORIGINAL_OBSERVATION_DIRECTORY_INVALID')
            from .l1_process_assessment import POLICY as finite_policy, assess as finite_assess
            if config.get('l1Policy') == finite_policy:
                if (set(refs)!={'project','builds','machineInventory','l1Execution'}
                        or refs['machineInventory'] is not None or detail.get('machineInventory') is not None):
                    raise ValueError('ORIGINAL_FINITE_L1_UNEXPECTED_PROOF_DEPENDENCY')
                from .program_l1_execution import check as check_execution
                ref=refs['l1Execution']
                if ref.get('path')!=str(directory/'l1-execution.json'):
                    raise ValueError('ORIGINAL_L1_EXECUTION_REFERENCE_REQUIRED')
                d.verify_snapshot(ref);execution=check_execution(ref['path'])
                if execution['project']!=refs['project'] or execution['builds']!=refs['builds']:
                    raise ValueError('ORIGINAL_L1_EXECUTION_BINDING_MISMATCH')
                if detail['observations']!=execution['observation']:
                    raise ValueError('ORIGINAL_L1_EXECUTION_OBSERVATION_MISMATCH')
                expected=finite_assess(execution);file=directory/'process-assessment.json'
                if (detail['obligationAssessment']!=expected or d.read(file)!=expected
                        or detail['reasonCodes']!=expected['l1ReasonCodes']
                        or layer['status']!=expected['l1Status'] or d.digest(file)!=layer['evidenceIdentity']):
                    raise ValueError('ORIGINAL_FINITE_L1_ASSESSMENT_REDERIVATION_MISMATCH')
                continue
            machine = refs.get('machineInventory')
            if detail.get('machineInventory') != machine or bool(machine) != bool(app):
                raise ValueError('ORIGINAL_MACHINE_INVENTORY_REQUIRED')
            if machine is not None and (not Path(machine['path']).resolve().is_relative_to(directory)
                    or Path(machine['path']).name != 'machine-inventory.json'):
                raise ValueError('ORIGINAL_MACHINE_INVENTORY_PATH_INVALID')
            function_proofs = refs.get('l1FunctionProofs')
            if bool(function_proofs) != bool(machine):
                raise ValueError('ORIGINAL_L1_FUNCTION_PROOFS_REQUIRED')
            if function_proofs is not None and function_proofs.get('path') != str(directory / 'l1-function-proofs.json'):
                raise ValueError('ORIGINAL_L1_FUNCTION_PROOFS_PATH_INVALID')
            if function_proofs is not None:
                proof_value = d.read(function_proofs['path'])
                if (proof_value.get('entryContracts') != config.get('l1FunctionContracts')
                        or proof_value.get('apiEntryRequest') != config.get('l1ApiRequest')):
                    raise ValueError('ORIGINAL_L1_FUNCTION_ENTRY_CONTRACT_MISMATCH')
            from .program_l1_execution import check as check_l1_execution
            execution_ref = refs.get('l1Execution')
            if (not isinstance(execution_ref, dict)
                    or execution_ref.get('path') != str(directory / 'l1-execution.json')):
                raise ValueError('ORIGINAL_L1_EXECUTION_REFERENCE_REQUIRED')
            d.verify_snapshot(execution_ref)
            execution = check_l1_execution(execution_ref['path'])
            if execution['project'] != refs['project'] or execution['builds'] != refs['builds']:
                raise ValueError('ORIGINAL_L1_EXECUTION_BINDING_MISMATCH')
            observed = detail['observations']
            if observed['caseIndices'] != list(range(len(spec['cases']))):
                raise ValueError('ORIGINAL_L1_ALL_DECLARED_CASES_REQUIRED')
            if observed != execution['observation']:
                raise ValueError('ORIGINAL_L1_EXECUTION_OBSERVATION_MISMATCH')
            # check_l1_execution above has already used the original comparator
            # on freshly checked commands/logs in this call. Reuse that result
            # rather than parsing/comparing the identical logs a second time.
            fresh = execution['observation']
            expected = project_assessment(spec, fresh, app, project_evidence=refs, _checked_execution=execution)
            file = directory / 'obligation-assessment.json'
            if (detail['obligationAssessment'] != expected or d.read(file) != expected
                    or detail['reasonCodes'] != expected['l1ReasonCodes']
                    or layer['status'] != expected['l1Status'] or d.digest(file) != layer['evidenceIdentity']):
                raise ValueError('ORIGINAL_OBLIGATION_ASSESSMENT_REDERIVATION_MISMATCH')


def acquire(run_path, request_path, output):
    readiness, run, refs = _inspection_context(run_path, request_path)
    # Bind before execution and verify again afterwards. Mutation during a run
    # leaves diagnostic files and a failed status, never a checked result.
    inputs = {'run': d.snapshot(run_path), 'requestTemplate': d.snapshot(request_path),
              **refs}
    runner = Runner(output, 'original-candidate-program-evaluation')
    try:
        runner.state['currentStage'] = 'original-evaluation-request'; runner.save()
        request_path_bound = runner.output / 'request.json'
        route.evaluation_request(run['translation']['path'], request_path, request_path_bound)
        request = original.load_evaluation_request(request_path_bound)
        runner.state['currentStage'] = 'original-program-evaluation'; runner.save()
        work = runner.output / 'evaluation'
        result = original.run_evaluation(request, work_directory=work)
        result_path = runner.output / 'evaluation-result.json'
        original.persist_evaluation_result(result, result_path)
        check_original_result(result, request, work)
        from . import native_scoped_l2 as scoped
        runner.state['currentStage'] = 'original-scoped-L2-acquisition'; runner.save()
        scoped_path = runner.output / 'scoped-l2-acquisition.json'
        scoped_value = scoped.acquire(result, request, work, scoped_path)
        for ref in inputs.values(): d.verify_snapshot(ref)
        value = d.seal({'schemaVersion': SCHEMA, 'verifier': current(),
                       'inputs': inputs, 'readiness': readiness,
                       'boundRequest': d.snapshot(request_path_bound),
                       'evaluationResult': d.snapshot(result_path),
                       'evaluationFiles': inventory(work), 'facts': summary(result),
                       'scopedL2Acquisition': {'record': d.snapshot(scoped_path),
                                               'facts': scoped.summary(scoped_value)},
                       'originalEvaluationInvoked': True,
                       'independentProgramAuditPerformed': False,
                       'semanticApproval': False, 'productionAcceptanceComplete': False},
                      'originalEvaluationIdentity')
        publish_checked(runner.output / 'result.json', value, check)
        runner.state.update(status='complete', currentStage='complete', acquisitionComplete=True)
        runner.save()
        return value
    except Exception as exc:
        runner.failure(runner.state['currentStage'], exc)
        raise


def check(path):
    """Check record consistency and artifacts, NOT independent program proof."""
    value = d.read(path); checked(value, 'originalEvaluationIdentity')
    compare(value['verifier'], current())
    if value['schemaVersion'] != SCHEMA:
        raise ValueError('ORIGINAL_EVALUATION_SCHEMA_INVALID')
    for ref in value['inputs'].values(): d.verify_snapshot(ref)
    for key in ('boundRequest', 'evaluationResult'): d.verify_snapshot(value[key])
    run = route.check_run(value['inputs']['run']['path'])
    template = value['inputs']['requestTemplate']['path']
    refs, _ = contracts(template)
    if value['inputs'] != {'run': d.snapshot(value['inputs']['run']['path']),
                           'requestTemplate': d.snapshot(template), **refs}:
        raise ValueError('ORIGINAL_EVALUATION_INPUTS_MISMATCH')
    if d.read(value['boundRequest']['path']) != route.bound_evaluation_request(run['translation']['path'], template):
        raise ValueError('ORIGINAL_EVALUATION_REQUEST_MISMATCH')
    work = Path(path).resolve().parent / 'evaluation'
    if value['evaluationFiles'] != inventory(work):
        raise ValueError('ORIGINAL_EVALUATION_FILES_CHANGED')
    result = d.read(value['evaluationResult']['path'])
    request = original.load_evaluation_request(value['boundRequest']['path'])
    check_original_result(result, request, work)
    from . import native_scoped_l2 as scoped
    scoped_path = Path(path).resolve().parent / 'scoped-l2-acquisition.json'
    acquisition = value['scopedL2Acquisition']
    if acquisition['record'] != d.snapshot(scoped_path):
        raise ValueError('ORIGINAL_SCOPED_L2_RECORD_MISMATCH')
    if acquisition['facts'] != scoped.summary(scoped.check(scoped_path, result, request, work)):
        raise ValueError('ORIGINAL_SCOPED_L2_SUMMARY_MISMATCH')
    if (value['facts'] != summary(result) or value['readiness'] != inspect(value['inputs']['run']['path'], template)
            or value['originalEvaluationInvoked'] is not True
            or value['independentProgramAuditPerformed'] is not False
            or value['semanticApproval'] is not False or value['productionAcceptanceComplete'] is not False):
        raise ValueError('ORIGINAL_EVALUATION_REDERIVATION_MISMATCH')
    return value

# Public readback owns a fresh, bounded verifier-source check.
from .verification_boundary import readonly_check as _readonly_check
check = _readonly_check(check)
