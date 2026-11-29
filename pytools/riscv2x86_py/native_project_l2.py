"""Run and read back the ORIGINAL operand provider on a finite project entry.

The result is one original L2 dimension attempt, not a substitute for the full
requirement-driven aggregator, L0/L1 prerequisites, canonical events or L3.
"""
from pathlib import Path
import json
from . import native_captured_deployment as d
from . import native_original_api as api
from . import native_project_evaluation as project
from .native_external_providers import checked
from .native_verifier_manifest import current, compare
from .project_acquisition import publish_checked
from .translation_validation import ValidationLevel
from .l1_differential import ARCHITECTURAL_COMPARISON_POLICY
from .validation_status import ValidationStatus
from .verification_session import measured

SCHEMA = 'riscv2x86.original-project-finite-L2-operands.v1'
PROVIDER = 'original-project-finite-typed-operands-v1'


def checked_requirements(spec_path, report_path, manifest_path):
    """Classify the exact independently audited native report, not a flag.

    The native adapter enriches the public CLI report with compiler authority.
    Its own original run/audit owns this report; automatic-command staging
    markers for a different report must not be invented or reused.
    """
    from .l2_eligibility import classify_l2_requirements, load_l2_requirement_manifest
    spec = project.check(spec_path)
    run = d.read(spec['run']['path']); d.verify_snapshot(run['translation'])
    translation = d.read(run['translation']['path']); reference = translation['report']
    d.verify_snapshot(reference)
    if d.snapshot(report_path) != reference:
        raise ValueError('PROJECT_REQUIREMENTS_AUDITED_REPORT_MISMATCH')
    manifest_ref = d.snapshot(manifest_path)
    value = load_l2_requirement_manifest(manifest_path)
    if value != classify_l2_requirements(d.read(report_path)):
        raise ValueError('PROJECT_REQUIREMENTS_REDERIVATION_MISMATCH')
    for ref in (spec['run'], run['translation'], reference, manifest_ref): d.verify_snapshot(ref)
    return value


def planning_descriptor(manifest, report, resolved):
    """Register ORIGINAL requirement resolution before runtime evidence exists.

    An empty catalogue is honest: the original resolver reports each missing
    provider/capability rather than a missing layer or a fabricated L2 pass.
    """
    value = registry_descriptor(None, [], manifest, report, resolved)
    config = value['config']
    config['providers'] = []; config['environmentCapabilities'] = []
    return value


def resolve_requirements(manifest, report, config):
    """Inspect every required dimension with the ORIGINAL resolver before runs."""
    from .l2_validator_resolution import provider_from_dict, resolve_fragment_execution_plan
    from .l2_semantic_profile import profile_from_finding
    providers = tuple(provider_from_dict(p) for p in config['providers'])
    rows = []
    for requirement in manifest['requirements']:
        fid = requirement['fragmentId']
        findings = [f for f in report['findings'] if (f.get('fragment') or {}).get('id') == fid]
        if len(findings) != 1: raise ValueError('PROJECT_REQUIREMENT_FRAGMENT_JOIN_REQUIRED')
        try:
            profile = profile_from_finding(findings[0])
            plan = resolve_fragment_execution_plan(manifest, providers, fid,
                execution_profile=config['executionProfile'], profile=profile,
                available_capabilities=config['environmentCapabilities'],
                environment_execution_profiles=config['environmentExecutionProfiles'])
            if plan is None: raise ValueError('PROJECT_REQUIREMENT_PLAN_MISSING')
            rows.append({'fragmentId': fid, 'requiredDimensions': requirement['requiredDimensions'],
                         'resolutionComplete': plan.complete, 'plan': plan.to_dict(), 'error': None})
        except ValueError as exc:
            rows.append({'fragmentId': fid, 'requiredDimensions': requirement['requiredDimensions'],
                         'resolutionComplete': False, 'plan': None, 'error': str(exc)})
    return rows


def configuration(api_result, output):
    """API checker is mandatory; paths alone never admit a new function."""
    value = api.check(api_result)
    inputs = d.read(Path(api_result).resolve().parent / 'inputs.json')
    spec = d.read(inputs['spec']['path'])
    run = d.read(spec['run']['path']); translation = d.read(run['translation']['path'])
    report = d.read(translation['report']['path'])
    builds = {s: d.read(inputs['builds'][s]['path']) for s in api.SIDES}
    config = {'schemaVersion': 'riscv2x86.auto-l2-operand-runner.v1',
        'translatedReport': translation['report']['path'], 'functions': report['functions'],
        'workDirectory': str(Path(output) / 'work'), 'replayDirectory': str(Path(output) / 'replay'),
        'compilerEliminationDirectory': str(Path(output) / 'compiler-elimination'),
        'timeoutSeconds': spec['timeoutSeconds'], 'seed': 0, 'qemuBinary': spec['qemu']['path'],
        'typedProjectEntry': {'specPath': inputs['spec']['path'], 'requestPath': inputs['request']['path'],
            **{s + 'Build': inputs['builds'][s]['path'] for s in api.SIDES}}}
    for s in api.SIDES:
        config[s + 'Path'] = builds[s]['input']['path']; config[s + 'Digest'] = builds[s]['input']['digest']
    return value, inputs, spec, translation, report, config


def entry_descriptor(spec_path, request_path, applicability_path, manifest, resolved):
    """Bind a checked typed request to the ORIGINAL formal builds, lazily.

    No API success is required to declare a provider. Its original entry
    backend checks the actual build receipts and instance admission when run.
    L0/L1 and all runtime/noninterference preconditions remain mandatory.
    """
    spec, request, selected, _, _ = api.request_context(spec_path, request_path)
    from .native_original_applicability import check as check_applicability
    app = check_applicability(applicability_path)
    if app['project'] != d.snapshot(spec_path):
        raise ValueError('L2_TYPED_ENTRY_APPLICABILITY_PROJECT_MISMATCH')
    run = d.read(spec['run']['path']); translation = d.read(run['translation']['path'])
    report = d.read(translation['report']['path'])
    rows = selected_findings(report, selected)
    cfg = {'schemaVersion': 'riscv2x86.auto-l2-operand-runner.v1',
        'translatedReport': translation['report']['path'], 'functions': report['functions'],
        'workDirectory': '${WORK_DIR}/project-typed-L2/${ATTEMPT_ID}',
        'replayDirectory': '${REPLAY_DIR}/${ATTEMPT_ID}-project-typed-L2',
        'compilerEliminationDirectory': '${WORK_DIR}/project-typed-L2/${ATTEMPT_ID}/compiler-elimination',
        'timeoutSeconds': spec['timeoutSeconds'], 'seed': 0, 'qemuBinary': spec['qemu']['path'],
        'typedProjectEntry': {'specPath': str(Path(spec_path).resolve()),
            'requestPath': str(Path(request_path).resolve()),
            'applicabilityPath': str(Path(applicability_path).resolve()),
            'sourceBuild': '${SOURCE_ARTIFACT_PATH}.project/result.json',
            'targetBuild': '${TARGET_ARTIFACT_PATH}.project/result.json'}}
    for side in api.SIDES:
        cfg[side + 'Path'] = '${' + side.upper() + '_PATH}'
        cfg[side + 'Digest'] = project.expected_input_digest(spec, side)
    return registry_descriptor(cfg, [(f['fragment']['id']) for _, f in rows],
        manifest, translation['report']['path'], resolved)


def check_entry_template(provider, registry_config):
    """Validate only the exact original formal-build template, never any '$' path."""
    return check_entry_templates([provider], registry_config)[0]


def check_entry_templates(providers, registry_config):
    """Check siblings together; no validity survives this public operation.

    Operand and shell providers share one checked entry. Regenerating that
    entire entry for every dimension recursively rechecked the same project.
    This local grouping performs one live derivation, then compares EACH exact
    provider and rechecks the referenced bytes before returning.
    """
    groups = {}; rows = []
    for provider in providers:
        typed = provider['config']['typedProjectEntry']
        paths = {key: typed[key] for key in ('specPath', 'requestPath', 'applicabilityPath')}
        key = tuple(paths.values())
        if key not in groups:
            refs = [d.snapshot(path) for path in key]
            expected = entry_descriptor(*key, registry_config['requirementManifestPath'],
                                        registry_config['resolvedPlanPath'])
            groups[key] = expected['config']['providers'], refs
        expected, _ = groups[key]
        matches = [p for p in expected if p['providerId'] == provider['providerId']]
        if len(matches) != 1 or matches[0] != provider:
            raise ValueError('ORIGINAL_TYPED_L2_FORMAL_BUILD_TEMPLATE_MISMATCH')
        rows.append(paths)
    for _, refs in groups.values():
        for ref in refs: d.verify_snapshot(ref)
    return rows


def selected_findings(report, selected):
    """Select by compiler INSTANCE identity; names never grant membership."""
    identities = selected['instanceBindingIdentities']
    if (not identities or any(not isinstance(i, str) or not i for i in identities)
            or len(set(identities)) != len(identities)):
        raise ValueError('L2_TYPED_SELECTED_INSTANCES_INVALID')
    rows = []
    for index, finding in enumerate(report['findings']):
        physical = finding.get('physicalEditBinding') or {}
        if physical.get('instanceBindingIdentity') in identities:
            rows.append((index, finding))
    actual = [(f.get('physicalEditBinding') or {})['instanceBindingIdentity'] for _, f in rows]
    if len(actual) != len(identities) or set(actual) != set(identities):
        raise ValueError('L2_TYPED_SELECTED_FINDING_INSTANCE_JOIN_REQUIRED')
    all_ids = [(f.get('fragment') or {}).get('id') for f in report['findings']]
    for _, finding in rows:
        fid = (finding.get('fragment') or {}).get('id')
        if not isinstance(fid, str) or not fid or all_ids.count(fid) != 1:
            raise ValueError('L2_TYPED_SELECTED_FRAGMENT_ID_AMBIGUOUS')
    return rows


def registry_descriptor(config, fragment_ids, manifest, report, resolved):
    """An ordinary ORIGINAL requirement-driven descriptor, with no new gate."""
    descriptor = {'type': 'requirement-driven', 'config': {
        'schemaVersion': 'riscv2x86.l2-requirement-driven-registry.v3',
        'requirementManifestPath': str(manifest), 'semanticProfilePath': str(report),
        'fragmentId': '${FRAGMENT_ID}', 'semanticProfileSource': 'translated-report',
        'providerSelectionUnit': 'fragment', 'executionProfile': 'rv64gc-user-to-x86_64-user',
        'environmentCapabilities': ['logical_operand_observation'],
        'environmentExecutionProfiles': ['rv64gc-user-to-x86_64-user'],
        'resolvedPlanPath': str(resolved), 'providers': [{
            'providerId': PROVIDER, 'supportedDimensions': ['logical_operands'],
            'supportedPatterns': ['branch', 'composite', 'jump', 'scalar'],
            'requiredCapabilities': ['logical_operand_observation'],
            'executionProfiles': ['rv64gc-user-to-x86_64-user'], 'bindingKind': 'automatic',
            'validatorType': 'automatic-l2-operand-differential',
            'configSchemaVersion': config['schemaVersion'] if config is not None else '',
            'config': config, 'fragmentIds': sorted(fragment_ids)}]}}
    if config is None:
        descriptor['config']['providers'] = []
        descriptor['config']['environmentCapabilities'] = []
    else:
        from .native_project_shell import effect_config, PROVIDER as SHELL_PROVIDER
        shell_config = effect_config(config)
        # RTL/object erasure are the SAME source/target/profile/instance
        # subject, independent of observation dimension. Their original
        # inspectors recheck live recipes, bytes and subjects on every call.
        # Share those retained compiler runs, never a validity decision. Keep
        # operand and shell executions/evidence in separate directories.
        for key in ('workDirectory', 'replayDirectory'):
            if key in shell_config: shell_config[key] += '-shell'
        descriptor['config']['environmentCapabilities'].append('shell_observation')
        descriptor['config']['providers'].append({
            'providerId': SHELL_PROVIDER, 'supportedDimensions': ['shell_semantics'],
            'supportedPatterns': ['scalar'], 'requiredCapabilities': ['shell_observation'],
            'executionProfiles': ['rv64gc-user-to-x86_64-user'], 'bindingKind': 'automatic',
            'validatorType': 'automatic-l2-effect-differential',
            'configSchemaVersion': shell_config['schemaVersion'], 'config': shell_config,
            'fragmentIds': sorted(fragment_ids)})
    return descriptor


@measured('native_project_l2.derive')
def derive(root, *, readback, checking_path=None):
    from .automatic_l2_operand import build_auto_l2_operand_validator, _emit
    from .native_original_applicability import check as check_applicability
    from .translation_attempt import load_translation_attempt_archive
    from .translation_artifact_binding import artifacts_from_report
    from .l2_evidence_closure import validated_provider_evidence
    from .l2_typed_entry import bind
    from .l2_eligibility import classify_l2_requirements
    root = Path(root).resolve(); inputs = d.read(root / 'inputs.json')
    checked(inputs, 'l2InputsIdentity'); compare(inputs['verifier'], current())
    for k in ('apiResult', 'applicability'): d.verify_snapshot(inputs[k])
    value, api_inputs, spec, translation, report, config = configuration(inputs['apiResult']['path'], root)
    config['typedProjectEntry']['applicabilityPath'] = inputs['applicability']['path']
    selected = value['function']
    functions = [f for f in report['functions'] if f.get('nativeCompilerDeclarationId') == selected['compilerDeclarationIdentity']]
    if len(functions) != 1: raise ValueError('L2_TYPED_SELECTED_DECLARATION_NOT_UNIQUE')
    function = functions[0]
    entry = bind(function, selected, d.read(api_inputs['request']['path'])['domain'])
    archive = load_translation_attempt_archive(translation['attemptArchive']['path'])
    artifacts = artifacts_from_report(translation['report']['path'], archive)
    rows = []; ids = []
    # All original findings remain in the manifest. This attempt supplies only
    # the selected compiler declaration and only the logical operand dimension.
    for i, finding in selected_findings(report, selected):
        fragment = finding.get('fragment') or {}
        fragment_id = fragment.get('id', ''); key = f'finding:{i}:{fragment_id}'
        artifact = artifacts.get(key)
        ids.append(fragment_id)
        if artifact is None:
            # There is no provider invocation to check admission in this case.
            # Keep the applicability dependency live even for a missing artifact.
            app = check_applicability(inputs['applicability']['path'])
            from .native_instance_execution import classify
            disposition = classify(finding, selected, app, api_inputs['spec'])
            rows.append({'findingId': key, 'fragmentId': fragment_id,
                'typedEntryIdentity': entry['entryIdentity'], 'status': 'inconclusive',
                'sourceConditionExcluded': disposition['sourceConditionExcluded'],
                'instanceExecutionDisposition': disposition,
                'detail': {'reasonCode': 'L2_TYPED_TRANSLATION_ARTIFACT_UNAVAILABLE'},
                'logicalOperandEvidenceChecked': False, 'canonicalInstructionCoverageVerified': False})
            continue
        cfg = {**config, 'workDirectory': str(root / ('finding-%06d' % i) / 'work'),
               'replayDirectory': str(root / ('finding-%06d' % i) / 'replay')}
        validator = build_auto_l2_operand_validator(cfg, readback=readback)
        layer = validator(level=ValidationLevel.L2, comparison_policy=ARCHITECTURAL_COMPARISON_POLICY,
                          translation_artifact=artifact, l2_provider_id=PROVIDER)
        detail = json.loads(layer.detail)
        disposition = detail.get('instanceExecutionDisposition')
        if disposition is None:
            raise ValueError('L2_TYPED_PROVIDER_CHECKED_ADMISSION_REQUIRED:' + layer.detail)
        # Recheck the subject, not the entire applicability graph a second
        # time. The provider has just checked the receipt and its dependencies.
        checked(disposition, 'dispositionIdentity')
        if (disposition['project'] != api_inputs['spec'] or disposition['fragmentId'] != fragment_id
                or disposition['functionBindingIdentity'] != selected['functionBindingIdentity']):
            raise ValueError('L2_TYPED_PROVIDER_ADMISSION_SUBJECT_MISMATCH')
        excluded = disposition['sourceConditionExcluded']
        closure, closure_reasons = (validated_provider_evidence(detail, artifact,
            dimension='logical_operands', provider_id=PROVIDER) if layer.status is ValidationStatus.VERIFIED else (None, ()))
        if layer.status is ValidationStatus.VERIFIED and (closure is None or closure_reasons):
            raise ValueError('L2_TYPED_ORIGINAL_EVIDENCE_CLOSURE_REJECTED:' + ','.join(closure_reasons))
        shell_layer = None; shell_closure = None
        if layer.status is ValidationStatus.VERIFIED:
            from .native_project_shell import build_validator, effect_config
            # Reuse the SAME retained execution through original readback;
            # shell proof/visit checks add a distinct dimension, not a rerun.
            shell_layer = build_validator(effect_config(cfg), readback=readback, operand_readback=True)(
                level=ValidationLevel.L2, comparison_policy=ARCHITECTURAL_COMPARISON_POLICY,
                translation_artifact=artifact, l2_provider_id=PROVIDER)
            if shell_layer.status is ValidationStatus.VERIFIED:
                shell_closure, shell_reasons = validated_provider_evidence(json.loads(shell_layer.detail),
                    artifact, dimension='shell_semantics', provider_id=PROVIDER)
                if shell_closure is None or shell_reasons:
                    raise ValueError('L2_TYPED_SHELL_EVIDENCE_CLOSURE_REJECTED')
        rows.append({'findingId': key, 'fragmentId': fragment_id, 'translationArtifactIdentity': artifact.identity,
            'typedEntryIdentity': entry['entryIdentity'], 'operandAuthorityReady': detail['operandAuthorityReady'],
            'authorityReasonCode': detail['authorityReasonCode'], 'sourceConditionExcluded': excluded,
            'instanceExecutionDisposition': disposition,
            'authorityDiagnostic': (finding.get('approvalArtifact') or {}).get('l2ScalarAuthorityFailure'),
            'status': layer.status.value, 'evidenceIdentity': layer.evidence_identity, 'detail': detail,
            'logicalOperandEvidenceChecked': closure is not None,
            'shellSemanticsEvidenceChecked': shell_closure is not None,
            'shellStatus': shell_layer.status.value if shell_layer else 'not_run',
            'shellDetail': json.loads(shell_layer.detail) if shell_layer else None,
            'canonicalInstructionCoverageVerified': False})
    if not rows: raise ValueError('L2_TYPED_SELECTED_TRANSLATION_ARTIFACT_REQUIRED')
    manifest = classify_l2_requirements(report)
    _emit(root / 'requirements.json', json.dumps(manifest, indent=2)+'\n', readback)
    template_config = {**config, 'workDirectory': '${WORK_DIR}/project-typed-L2/${ATTEMPT_ID}',
                       'compilerEliminationDirectory': '${WORK_DIR}/project-typed-L2/${ATTEMPT_ID}/compiler-elimination',
                       'replayDirectory': '${REPLAY_DIR}/${ATTEMPT_ID}-project-typed-L2'}
    descriptor = registry_descriptor(template_config, ids, root / 'requirements.json',
        translation['report']['path'], '${REPLAY_DIR}/${ATTEMPT_ID}-project-L2-plan.json')
    _emit(root / 'registry-descriptor.json', json.dumps(descriptor, indent=2)+'\n', readback)
    excluded_files = {root / 'result.json'}
    if checking_path is not None: excluded_files.add(Path(checking_path).resolve())
    inventory = [d.snapshot(p) for p in sorted(root.rglob('*')) if p.is_file() and p not in excluded_files]
    for k in ('apiResult', 'applicability'): d.verify_snapshot(inputs[k])
    return d.seal({'schemaVersion': SCHEMA, 'inputs': d.snapshot(root / 'inputs.json'),
        'entryContract': entry, 'caseCount': value['caseCount'], 'instances': rows, 'inventory': inventory,
        'registryDescriptor': d.snapshot(root / 'registry-descriptor.json'),
        'originalLogicalOperandsVerified': all(r['logicalOperandEvidenceChecked'] for r in rows),
        'formalValidationPerformed': False, 'semanticApproval': False, 'productionAcceptanceComplete': False,
        'scope': 'original-logical-operand-provider-under-finite-entry-not-complete-L2-or-program-acceptance'}, 'projectL2Identity')


def check(path):
    value = d.read(path); checked(value, 'projectL2Identity')
    if value != derive(Path(path).resolve().parent, readback=True, checking_path=path):
        raise ValueError('L2_TYPED_RESULT_REDERIVATION_MISMATCH')
    return value


def acquire(api_result, applicability, output):
    root = Path(output).resolve(); root.mkdir(parents=True, exist_ok=False)
    inputs = d.seal({'apiResult': d.snapshot(api_result), 'applicability': d.snapshot(applicability),
                     'verifier': current()}, 'l2InputsIdentity')
    project.write(root / 'inputs.json', inputs)
    value = derive(root, readback=False)
    publish_checked(root / 'result.json', value, check)
    return value
