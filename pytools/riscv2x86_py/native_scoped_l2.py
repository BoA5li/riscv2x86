"""Acquire original finite typed L2 evidence while strict program L1 is open.

This never inserts a layer into the original evaluation or changes its status.
Only the existing typed operand/register-shell backends may run, after original
L0 and bounded process agreement. Each backend STILL checks its own entry,
observer shell, instance applicability and recorded build preconditions.
"""
import json
from pathlib import Path

from . import native_captured_deployment as d
from . import native_original_evaluation as bridge
from .l2_provider_artifacts import raw_result
from .translation_validation import ValidationLevel, ProgramArtifact, load_validation_plan, load_target_environment
from .l1_differential import ARCHITECTURAL_COMPARISON_POLICY
from .validation_runtime_registry import validation_runtime_registry_from_dict, VALIDATION_RUNTIME_REGISTRY_SCHEMA

SCHEMA = 'riscv2x86.scoped-original-L2-acquisition.v1'


def catalogue_disposition(request):
    """Separate absent catalogues, missing entries and unsupported providers."""
    descriptor = request.runtime_registry_template.get('validators', {}).get('L2', {})
    from .l2_compiler_interface import VALIDATOR
    if descriptor.get('type') == VALIDATOR: return 'compiler-interface-policy'
    if descriptor.get('type') != 'requirement-driven': return 'no-typed-original-catalogue'
    providers = descriptor['config'].get('providers')
    if not isinstance(providers, list):
        raise ValueError('SCOPED_L2_PROVIDER_CATALOGUE_INVALID')
    if not providers: return 'no-typed-original-catalogue'
    if any(not p.get('config', {}).get('typedProjectEntry') for p in providers):
        return 'typed-project-entry-required'
    if any(p.get('validatorType') != 'automatic-l2-operand-differential' and not (
            p.get('validatorType') == 'automatic-l2-effect-differential'
            and p['config'].get('mode') == 'typed-project-register-shell') for p in providers):
        return 'typed-provider-unsupported'
    return 'typed-original-catalogue'


def typed_catalogue(request):
    return catalogue_disposition(request) == 'typed-original-catalogue'


def disposition(attempt, request):
    """Eligibility to ASK original providers, not permission to execute C."""
    catalogue = catalogue_disposition(request)
    if catalogue != 'typed-original-catalogue': return catalogue
    from .native_project_comparison import FIELD, validate
    config = request.runtime_registry_template['validators']['L2']['config']
    if FIELD in config:
        value = validate(config)
        if request.comparison_policy != value['incomingPolicy']:
            return 'comparison-policy-mismatch'
    elif request.comparison_policy != ARCHITECTURAL_COMPARISON_POLICY:
        return 'comparison-contract-required'
    if attempt.get('effectiveValidationProfile') not in ('architectural', 'microarch', 'microarch_diagnostic'):
        return 'architectural-L2-not-requested'
    layers = (attempt.get('validation') or {}).get('layers', [])
    if any(row['level'] == 'L2' for row in layers): return 'formal-L2-already-attempted'
    if ([row['level'] for row in layers] != ['L0', 'L1']
            or layers[0]['status'] != 'verified' or layers[1]['status'] != 'inconclusive'
            or attempt['status'] != 'inconclusive'):
        return 'strict-prerequisite-not-observed'
    assessment = json.loads(layers[1]['detail']).get('obligationAssessment', {})
    observation = json.loads(layers[1]['detail']).get('observations', {})
    if (assessment.get('l1Status') != 'inconclusive'
            or assessment.get('boundedProcessObservableStatus') != 'observed-match'
            or not assessment.get('l1ReasonCodes') or not observation.get('cases')
            or observation.get('executionBudgetFailed') is not False
            or observation.get('loaderListFailed') is not False
            or observation.get('exitOutsideDeclaredDomain') is not False
            or observation.get('mismatches') != []):
        return 'bounded-process-agreement-required'
    return 'acquire-under-original-provider-preconditions'


def _shape(result, request, rows):
    return {'schemaVersion': SCHEMA, 'evaluationIdentity': result['evaluationIdentity'],
        'requestIdentity': result['requestIdentity'], 'attempts': rows,
        'formalLayerStatusChanged': False, 'canonicalInstructionCoverageVerified': False,
        'semanticApproval': False, 'productionAcceptanceComplete': False,
        'scope': 'finite-typed-provider-acquisition-not-formal-layer-or-program-acceptance'}


def acquire(result, request, work, output):
    """Invoke the ORIGINAL requirement resolver, aggregator and providers."""
    rows = []
    for attempt in result['attempts']:
        state = disposition(attempt, request)
        row = {'attemptArtifactId': attempt['attemptArtifactId'], 'disposition': state, 'result': None}
        if state == 'acquire-under-original-provider-preconditions':
            artifact, config = bridge.typed_l2_context(result, request, work, attempt)
            registry = validation_runtime_registry_from_dict({
                'schemaVersion': VALIDATION_RUNTIME_REGISTRY_SCHEMA, 'version': 'original-scoped-acquisition.v1',
                'validators': {'L2': {'type': 'requirement-driven', 'config': config}}})
            layer = registry.validator_for(ValidationLevel.L2)(
                level=ValidationLevel.L2, translation_artifact=artifact,
                source_program_artifact=ProgramArtifact(**result['sourceProgramArtifact']),
                target_program_artifact=ProgramArtifact(**result['targetProgramArtifact']),
                validation_plan=load_validation_plan(request.validation_plan),
                target_environment=load_target_environment(request.target_environment).to_dict(),
                comparison_policy=request.comparison_policy)
            row['result'] = raw_result(layer)
            bridge.check_typed_l2_layer(row['result'], artifact, config, work)
        rows.append(row)
    value = _shape(result, request, rows)
    from .native_project_evaluation import write
    write(output, value)
    return check(output, result, request, work)


def check(path, result, request, work):
    """Recheck original invocation closures/retained executions; run no tools."""
    value = d.read(path); rows = value.get('attempts')
    if not isinstance(rows, list) or len(rows) != len(result['attempts']):
        raise ValueError('SCOPED_L2_ATTEMPT_ACCOUNTING_MISMATCH')
    for row, attempt in zip(rows, result['attempts']):
        state = disposition(attempt, request)
        if (set(row) != {'attemptArtifactId', 'disposition', 'result'}
                or row['attemptArtifactId'] != attempt['attemptArtifactId'] or row['disposition'] != state):
            raise ValueError('SCOPED_L2_ATTEMPT_BINDING_MISMATCH')
        if state == 'acquire-under-original-provider-preconditions':
            if not isinstance(row['result'], dict) or row['result'].get('level') != 'L2':
                raise ValueError('SCOPED_L2_ORIGINAL_RESULT_REQUIRED')
            artifact, config = bridge.typed_l2_context(result, request, work, attempt)
            bridge.check_typed_l2_layer(row['result'], artifact, config, work)
        elif row['result'] is not None:
            raise ValueError('SCOPED_L2_UNAUTHORIZED_RESULT')
    if value != _shape(result, request, rows):
        raise ValueError('SCOPED_L2_SCOPE_OR_EVALUATION_MISMATCH')
    return value


def summary(value):
    """Keep formal execution and bounded acquisition in separate fields."""
    from .l2_results import L2FragmentResult
    rows = []
    for row in value['attempts']:
        result = row['result']
        fragment = L2FragmentResult.from_dict(json.loads(result['detail'])) if result else None
        rows.append({'attemptArtifactId': row['attemptArtifactId'], 'disposition': row['disposition'],
            'status': result['status'] if result else 'not_run',
            'dimensions': [r.to_dict() for r in fragment.dimension_results] if fragment else [],
            'reasonCodes': sorted({reason for r in fragment.dimension_results
                                   for reason in r.reason_codes}) if fragment else [row['disposition']]})
    return {'attempts': rows, 'scope': value['scope'], 'formalLayerStatusChanged': False,
            'semanticApproval': False, 'productionAcceptanceComplete': False}
