"""Provider contract for a declared, observed execution mechanism."""
from dataclasses import dataclass
import json
from pathlib import Path

from .l3_intent_requirements import _sha, _text
from .l3_trace_support import identity

SCHEMA = 'riscv2x86.l3-executed-mechanism-contract.v1'
FENCE = {'propertyId': 'sync.fence-mechanism', 'dimension': 'execution_mechanism',
         'unit': 'fragment'}
FIELDS = {
    'schemaVersion': SCHEMA, 'mechanism': 'ordinary-memory-fence',
    'fragmentId': 'fragment_id', 'experimentId': 'experiment_id',
    'translationPlanId': 'translation_plan_id', 'proofIdentity': 'proof_identity',
    'intentProfileIdentity': 'intent_profile_identity', 'requirementIdentity': 'requirement_identity',
    'approvedTargetRelationIdentity': 'approved_target_relation_identity', 'programId': 'program_id',
}


@dataclass(frozen=True)
class MechanismContract:
    payload: dict
    fragment_id: str
    experiment_id: str
    translation_plan_id: str
    proof_identity: str
    intent_profile_identity: str
    requirement_identity: str
    approved_target_relation_identity: str
    program_id: str

    @property
    def identity(self):
        return identity(self.payload)


def load(path):
    return parse(json.loads(Path(path).read_text()))


def parse(value):
    if (not isinstance(value, dict) or set(value) != set(FIELDS)
            or value['schemaVersion'] != SCHEMA or value['mechanism'] != 'ordinary-memory-fence'):
        raise ValueError('L3_MECHANISM_CONTRACT_INVALID')
    fields = {attribute: (_sha(value[key], key) if key.endswith('Identity') else _text(value[key], key))
              for key, attribute in FIELDS.items() if key not in {'schemaVersion', 'mechanism'}}
    return MechanismContract(value, **fields)


EXPERIMENT = 'executed-ordinary-memory-fence.v1'


def derive(requirement, artifact):
    payload = {
        'schemaVersion': SCHEMA, 'mechanism': 'ordinary-memory-fence',
        'experimentId': EXPERIMENT, 'translationPlanId': artifact.translation_plan_id,
        'intentProfileIdentity': requirement['profileIdentity'],
        **{key: requirement[key] for key in ('fragmentId', 'proofIdentity', 'requirementIdentity',
                                            'approvedTargetRelationIdentity', 'programId')},
    }
    return parse(payload)
