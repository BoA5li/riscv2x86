"""Retain positive compiler-region demands without granting execution authority."""
from .l3_intent_requirements import _hash, _unknown_profile, parse_l3_intent_profile

DIMENSIONS = {'control.fragment-events': ('control_flow', 'control_flow'),
              'memory.fragment-access': ('access_pattern', 'memory_access'),
              'synchronization.fragment-events': ('synchronization', 'synchronization')}


def source_demands(profile):
    # A known read or write survives a missing object-relative binding.
    # Missing bits are never evidence of absence, even for scalar fragments.
    memory, control = profile.memory_shape, profile.control_flow_shape
    order = profile.ordering_shape
    props = []
    if any((control.continuation_count, control.direct_jump, control.indirect,
            control.internal_branch, control.multiple_exits, control.external)):
        props.append('control.fragment-events')
    if memory.reads or memory.writes or memory.atomic:
        props.append('memory.fragment-access')
    if (memory.atomic or order.memory_barrier or order.instruction_visibility
            or profile.privileged_shape.present):
        props.append('synchronization.fragment-events')
    return [dict(propertyId=k, dimension=DIMENSIONS[k][0], unit='fragment') for k in props]


def pending_profile(finding, artifact, *, allow_relation=False):
    """For compiler-bound findings after archive replay, only on a prerequisite refusal."""
    from .l2_semantic_profile import profile_from_finding
    from .l2_effect_proof import effect_proof_facts_from_dict
    fid = finding['fragment']['id']
    unknown = _unknown_profile(fid).to_dict()
    try:
        a = finding['approvalArtifact']
        profile = profile_from_finding(finding)
        facts = effect_proof_facts_from_dict(a['l2EffectProofFacts'])
        if (finding.get('translationOutcome') not in ('emitted', 'strengthened')
                or a.get('proofStatus') != 'approved' or not facts.complete
                or a.get('architectureSemanticsPreserved') is not True
                or a.get('shellSemanticsPreserved') is not True
                or (not allow_relation and artifact.effect_relation_set_identity)
                or not (artifact.fragment_id == facts.fragment_id == profile.fragment_id == fid)
                or not (a['l2SemanticProfileIdentity'] == profile.profile_identity ==
                        artifact.l2_semantic_profile_identity)
                or not (facts.proof_identity == artifact.proof_identity == a['proofIdentity'])
                or not (facts.plan_identity == artifact.translation_plan_id == a['planId'])
                or not (facts.constraint_identity == artifact.constraint_id == a['constraintsId'])
                or facts.renderer_contract_identity != a['rendererContractIdentity']):
            return unknown
        props = source_demands(profile)
        body = dict(unknown)
        body.pop('profileIdentity')
        body.update(requiredProperties=props,
                    experimentClasses=sorted({DIMENSIONS[p['propertyId']][1] for p in props}),
                    sourceIntent='pending-source-events.v1',
                    producer=dict(unknown['producer'], proofIdentity=facts.proof_identity))
        return parse_l3_intent_profile(dict(body, profileIdentity=_hash(body)), fragment_id=fid).to_dict()
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        return unknown
