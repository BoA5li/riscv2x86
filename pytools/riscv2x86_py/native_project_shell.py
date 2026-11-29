"""Finite typed register-shell projection of ORIGINAL checked executions.

No new translator or harness: the original operand runner owns the compiler
ingress, exact instance admission, observer materialization, execution and
readback. A separate original shell proof and nonempty per-case visit binding
are required; operand agreement alone never grants this dimension.
"""
import json
from pathlib import Path

from . import native_captured_deployment as d
from .automatic_l2_operand import build_auto_l2_operand_validator, _emit
from .l2_dimensions import L2Dimension
from .l2_evidence_closure import (L2DimensionEvidence, provider_evidence_fields,
    validated_provider_evidence, provider_precondition_detail,
    L2ProviderExecutionDisposition)
from .l2_fragment_execution import identity
from .translation_validation import ValidationLayerResult, ValidationLevel
from .validation_status import ValidationStatus

MODE = 'typed-project-register-shell'
PROVIDER = 'original-project-finite-typed-shell-v1'


def effect_config(operand_config):
    return {**operand_config, 'schemaVersion': 'riscv2x86.auto-l2-effect-runner.v1',
            'mode': MODE}


def _project(authority, observation, finding, artifact):
    """Project only the proven pure-register whole-statement observer rule."""
    from .l2_effect_proof import effect_proof_facts_from_dict
    from .l2_observer_shell import validate_observer_shell_decision, source_shell_identity
    local = authority.get('localObservationPlan')
    if not isinstance(local, dict):
        raise ValueError('L2_TYPED_SHELL_WHOLE_STATEMENT_OBSERVER_REQUIRED')
    decision = local.get('shellCompatibilityDecision')
    validate_observer_shell_decision(decision)
    approval = finding['approvalArtifact']
    facts = effect_proof_facts_from_dict(approval['l2EffectProofFacts'])
    if (decision['disposition'] != 'supported' or decision['reasonCodes']
            or decision['fragmentId'] != artifact.fragment_id
            or decision['proofIdentity'] != artifact.proof_identity
            or decision['sourceShellIdentity'] != source_shell_identity(finding['fragment'])
            or artifact.shell_facts_identity != identity({
                'schemaVersion': 'riscv2x86.shell-relation-binding.v1',
                'fragmentId': artifact.fragment_id, 'proofIdentity': facts.proof_identity,
                'shellRelation': facts.shell_relation.to_dict()})
            or decision['effectFactsIdentity'] != facts.to_dict()['factsIdentity']
            or decision['shellRelationIdentity'] != identity(facts.shell_relation.to_dict())
            or decision['effectRelationSetIdentity'] != artifact.effect_relation_set_identity
            or not facts.complete or not facts.shell_relation.complete
            or any(x.effect_kind != 'ScalarResult' for x in (*facts.source_effects, *facts.target_effects))
            or any(x.relation_kind != 'exact' for x in facts.relations)):
        raise ValueError('L2_TYPED_SHELL_PROOF_BINDING_MISMATCH')
    if (observation['fragmentId'] != artifact.fragment_id
            or observation.get('localObservationPlanIdentity') != local['planIdentity']
            or observation.get('authorityIdentity') != authority['authorityIdentity']):
        raise ValueError('L2_TYPED_SHELL_OBSERVER_BINDING_MISMATCH')
    case_count = observation.get('entryCaseCount')
    if type(case_count) is not int or case_count < 1:
        raise ValueError('L2_TYPED_SHELL_CASE_DOMAIN_REQUIRED')
    sides = {}
    for side in ('source', 'target'):
        payload = observation[side + 'TracePayload']; visits = payload.get('visits')
        if (not isinstance(visits, list) or not visits
                or len(visits) != len(payload['boundary'])
                or len(visits) != len(payload['internal'])
                or any(not isinstance(v, list) or len(v) != 2
                       or any(type(i) is not int for i in v) for v in visits)):
            raise ValueError('L2_TYPED_SHELL_INSTANCE_VISITS_REQUIRED')
        expected = []
        for case in range(case_count):
            count = sum(v[0] == case for v in visits)
            if not count: raise ValueError('L2_TYPED_SHELL_CASE_NOT_OBSERVED')
            expected.extend([[case, ordinal] for ordinal in range(count)])
        if visits != expected: raise ValueError('L2_TYPED_SHELL_VISIT_ORDER_INVALID')
        sides[side] = {'visits': visits, 'traceIdentity': identity(payload),
                       'shellProofIdentity': decision['decisionIdentity'],
                       'shellRelationIdentity': decision['shellRelationIdentity']}
    if sides['source']['visits'] != sides['target']['visits']:
        raise ValueError('L2_TYPED_SHELL_VISIT_RELATION_MISMATCH')
    return {'schemaVersion': 'riscv2x86.finite-typed-register-shell-observation.v1',
            'fragmentId': artifact.fragment_id, 'shellDecision': decision,
            'localObservationPlanIdentity': local['planIdentity'],
            'operandObservationIdentity': identity(observation),
            'inputDomain': observation['inputDomain'], 'caseCount': case_count,
            'source': sides['source'], 'target': sides['target'],
            'scope': 'finite-typed-register-shell-under-approved-observer-not-program-ABI-or-canonical-coverage'}


def build_validator(config, *, readback=False, operand_readback=None):
    if config.get('mode') != MODE or 'typedProjectEntry' not in config:
        raise ValueError('L2_TYPED_SHELL_PROJECT_ENTRY_REQUIRED')
    operand_config = {k: v for k, v in config.items() if k != 'mode'}
    operand_config['schemaVersion'] = 'riscv2x86.auto-l2-operand-runner.v1'
    operand = build_auto_l2_operand_validator(operand_config,
        readback=readback if operand_readback is None else operand_readback)

    def run(**kwargs):
        # This invokes the SAME original provider, including its exclusions and
        # readback. Never promote a provider refusal or a zero-visit execution.
        result = operand(**kwargs)
        if result.status is not ValidationStatus.VERIFIED:
            return result
        try:
            artifact = kwargs['translation_artifact']; pid = kwargs['l2_provider_id']
            detail = json.loads(result.detail)
            closure, reasons = validated_provider_evidence(detail, artifact,
                dimension='logical_operands', provider_id=pid)
            if closure is None or reasons:
                raise ValueError('L2_TYPED_SHELL_ORIGINAL_OPERAND_CLOSURE_REQUIRED')
            replay = Path(config['replayDirectory'])
            paths = [replay / 'operand-authority.json', replay / 'operand-observation.json',
                     Path(config['translatedReport'])]
            refs = [d.snapshot(path) for path in paths]
            authority, observation, report = [d.read(path) for path in paths]
            if identity(observation) != result.evidence_identity:
                raise ValueError('L2_TYPED_SHELL_OPERAND_OBSERVATION_CHANGED')
            from .automatic_l2_operand import _finding
            finding = _finding(report, artifact.fragment_id)
            shell = _project(authority, observation, finding, artifact)
            shell['operandProviderEvidence'] = detail
            for ref in refs: d.verify_snapshot(ref)
            evidence = identity(shell)
            _emit(replay / 'shell-observation.json', json.dumps(shell, indent=2, sort_keys=True)+'\n', readback)
            fields = provider_evidence_fields(artifact, provider_id=pid,
                harness_identity=observation['harnessDigest'],
                execution_nonce={'operandObservationIdentity': result.evidence_identity,
                                 'inputDomain': shell['inputDomain']},
                dimensions=(L2Dimension.SHELL_SEMANTICS,),
                dimension_evidence={L2Dimension.SHELL_SEMANTICS: L2DimensionEvidence(
                    identity(shell['source']), identity(shell['target']),
                    ('constraints', 'clobbers', 'compiler_visibility', 'continuation',
                     'whole_statement_observer_compatibility', 'per_case_instance_visits'))},
                execution_disposition=L2ProviderExecutionDisposition.EXECUTED_VERIFIED)
            return ValidationLayerResult(ValidationLevel.L2, ValidationStatus.VERIFIED,
                evidence, json.dumps({'schemaVersion': 'riscv2x86.finite-typed-shell-result.v1',
                    'status': 'verified', 'reasonCode': '', 'fragmentId': artifact.fragment_id,
                    'observationEvidenceIdentity': evidence, 'replayArtifact': 'shell-observation.json',
                    'scope': shell['scope'], **fields}, sort_keys=True))
        except (KeyError, TypeError, ValueError, OSError) as exc:
            return ValidationLayerResult(ValidationLevel.L2, ValidationStatus.INCONCLUSIVE,
                detail=json.dumps(provider_precondition_detail('L2_TYPED_SHELL_EVIDENCE_INCOMPLETE', detail=str(exc))))
    return run
