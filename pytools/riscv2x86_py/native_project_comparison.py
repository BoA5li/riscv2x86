"""Checked per-layer comparison contracts for original captured projects.

Process byte comparison and architectural operand comparison have distinct
owners. This adapter changes only an explicitly bound L2 invocation policy.
It never changes a translation, layer gate, dimension or approval result.
"""
from pathlib import Path

from . import native_captured_deployment as d
from .l1_differential import ARCHITECTURAL_COMPARISON_POLICY
from .verification_session import measured

SCHEMA = 'riscv2x86.project-layer-comparison-contract.v1'
PROCESS_POLICY = 'exit-code-stdout-stderr-exact-bytes.v1'
FIELD = 'comparisonContract'


def contract(spec_path, project_identity, config):
    """Pure construction from a project already checked by the request owner."""
    body = {'schemaVersion': SCHEMA, 'owner': 'original-captured-project',
        'level': 'L2', 'projectSpecPath': str(Path(spec_path).resolve()),
        'projectEvaluationIdentity': project_identity,
        'incomingPolicy': PROCESS_POLICY, 'providerPolicy': ARCHITECTURAL_COMPARISON_POLICY,
        'semanticProfilePath': config['semanticProfilePath'],
        'requirementManifestPath': config['requirementManifestPath']}
    return dict(body, contractIdentity=d.identity(body))


@measured('native_project_comparison.validate')
def validate(config):
    """Recheck live project/report/requirements; a digest alone grants nothing."""
    value = config.get(FIELD)
    keys = {'schemaVersion', 'owner', 'level', 'projectSpecPath',
        'projectEvaluationIdentity', 'incomingPolicy', 'providerPolicy',
        'semanticProfilePath', 'requirementManifestPath', 'contractIdentity'}
    if not isinstance(value, dict) or set(value) != keys:
        raise ValueError('PROJECT_COMPARISON_CONTRACT_SCHEMA_INVALID')
    path = value['projectSpecPath']
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise ValueError('PROJECT_COMPARISON_ABSOLUTE_SPEC_REQUIRED')
    if (value['schemaVersion'] != SCHEMA or value['owner'] != 'original-captured-project'
            or value['level'] != 'L2' or value['incomingPolicy'] != PROCESS_POLICY
            or value['providerPolicy'] != ARCHITECTURAL_COMPARISON_POLICY
            or value['semanticProfilePath'] != config['semanticProfilePath']
            or value['requirementManifestPath'] != config['requirementManifestPath']
            or value['contractIdentity'] != d.identity({k: v for k, v in value.items()
                                                        if k != 'contractIdentity'})):
        raise ValueError('PROJECT_COMPARISON_CONTRACT_BINDING_MISMATCH')
    ref = d.snapshot(path)
    from .native_project_l2 import checked_requirements
    checked_requirements(path, config['semanticProfilePath'], config['requirementManifestPath'])
    spec = d.read(path)
    if (spec['projectEvaluationIdentity'] != value['projectEvaluationIdentity']
            or value != contract(path, spec['projectEvaluationIdentity'], config)):
        raise ValueError('PROJECT_COMPARISON_PROJECT_IDENTITY_MISMATCH')
    # The contract cannot make arbitrary command providers eligible for this
    # route. Every actual original backend still validates its own full entry.
    for provider in config['providers']:
        typed = provider.get('config', {}).get('typedProjectEntry')
        kind = provider.get('validatorType')
        if (not isinstance(typed, dict) or typed.get('specPath') != path
                or kind not in ('automatic-l2-operand-differential', 'automatic-l2-effect-differential')
                or (kind == 'automatic-l2-effect-differential'
                    and provider['config'].get('mode') != 'typed-project-register-shell')):
            raise ValueError('PROJECT_COMPARISON_PROVIDER_OWNER_MISMATCH')
    d.verify_snapshot(ref)
    return value


def wrap(validator, config):
    """One dispatch path for formal L2 and supplemental acquisition."""
    from .translation_validation import ValidationLevel
    def run(**kwargs):
        value = validate(config)
        if kwargs.get('level') is not ValidationLevel.L2:
            raise ValueError('PROJECT_COMPARISON_LEVEL_MISMATCH')
        if kwargs.get('comparison_policy') != value['incomingPolicy']:
            raise ValueError('PROJECT_COMPARISON_INCOMING_POLICY_MISMATCH')
        result = validator(**{**kwargs, 'comparison_policy': value['providerPolicy']})
        validate(config)
        return result
    return run
