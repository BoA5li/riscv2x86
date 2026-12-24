"""Bind existing privileged execution facts to one reviewed CSR state contract."""
from hashlib import sha256
import json
from .privileged_execution_sidecar import privileged_execution_sidecar_from_dict
from .semantic_content import semantic_identity
from .csr_state_contract import validate_state_contract


def checked_execution(data, digest, environment, fragment_ids, source_digest):
    if 'sha256:' + sha256(data).hexdigest() != digest:
        raise ValueError('CSR_EXECUTION_SIDECAR_CHANGED')
    if (environment is None or environment.semantic_family != 'logical_csr_state'
            or environment.source_digest != source_digest
            or fragment_ids != [environment.fragment_id]):
        raise ValueError('CSR_EXECUTION_SCOPE_MISMATCH')
    payload = json.loads(data)
    sidecar = privileged_execution_sidecar_from_dict(payload)
    facts = sidecar.facts_for(environment.fragment_id)
    if len(sidecar.facts_by_fragment_id) != 1 or facts is None or not facts.complete:
        raise ValueError('CSR_EXECUTION_FACTS_INCOMPLETE')
    validate_state_contract(environment.runtime_registry.state_contract,
                            source_execution=semantic_identity(facts))
    return payload


def bind_state_execution(state, facts, registry):
    from dataclasses import replace
    validate_state_contract(registry.state_contract, source_execution=semantic_identity(facts))
    return replace(state, controlled_execution_facts=facts)
