"""Replay the compiler interface of approved ordinary RW fences, without execution."""
from .l2_effect_proof import identity

MFENCE = 'x86.gnu-att.mfence.ordinary-rw.v2'


def candidate(approval):
    # Routing is not acceptance. Missing proof data must reach replay.
    return (approval.get('l2PatternKind') == 'fence'
            and approval.get('rendererSemanticContractId') == MFENCE)


def require(ok, reason):
    if not ok:
        raise ValueError('l2.interface.fence-' + reason)


def replay(finding, source, report, edit, replacement):
    from .mechanism_route_checks import compiler_bound_finding
    from .approved_replacement import approved_replacement
    bound, snapshot = compiler_bound_finding(source, report, finding['fragment']['id'])
    require(bound == finding and finding['sourceDigest'] == edit.before_file_digest
            and (finding['rewriteBeginOffset'], finding['rewriteEndOffset']) ==
                (edit.begin_offset, edit.end_offset), 'edit-binding')
    require(approved_replacement(bound) == replacement, 'replacement-binding')
    return check_contract(bound, snapshot['functions'], replacement)


def check_contract(finding, functions, replacement):
    from .automatic_l2_authority import _fence_authority
    from .l2_authority import l2_authority_sidecar_from_dict
    from .l2_fence_ordering import fence_proof_facts_from_dict
    from .phase6f_renderer import GnuAsmNode, _serialize_asm
    a = finding['approvalArtifact']
    f = finding['fragment']
    require(candidate(a) and a.get('shellSemanticsPreserved') is True
            and a.get('architectureSemanticsPreserved') is True
            and finding['l2SemanticProfile']['patternKind'] == 'fence', 'approval')
    require(f.get('isVolatile') is True and f.get('inputs') == f.get('outputs') == []
            and not any(f.get(k) for k in ('hasAsmGoto','gotoLabels','hasExternalControlFlow'))
            and sorted(f['clobbers']) in (['memory'], ['cc','memory']), 'source-shell')
    # FENCE with normal mode and both masks RW. Never admit FENCE.I or I/O.
    require(bytes.fromhex(finding['machineCodeHex']) == bytes.fromhex('0f003003'), 'source-encoding')
    require(a.get('l2FenceProofFacts') and a.get('l2EffectProofFacts')
            and a.get('l2AuthoritySidecar'), 'proof-missing')
    facts = fence_proof_facts_from_dict(a['l2FenceProofFacts'])
    require(facts.complete and not facts.instruction_visibility
            and facts.source_ordering == facts.target_ordering == 'rw_rw'
            and facts.source_compiler_ordering and facts.target_compiler_ordering, 'domain')
    side = l2_authority_sidecar_from_dict(a['l2AuthoritySidecar'])
    rebuilt = _fence_authority(finding, functions, side.producer.producer_binary_digest)
    require(rebuilt is not None and rebuilt.to_dict() == side.to_dict(), 'authority')
    clobbers = tuple(sorted(f['clobbers']))
    expected = _serialize_asm(GnuAsmNode('mfence', True, (), (), clobbers), is_goto=False)
    require(expected == replacement, 'target-shell')
    return identity(dict(schemaVersion='riscv2x86.l2-ordinary-rw-interface.v1',
                         source=finding['sourceDigest'], fragment=f['id'],
                         authority=side.authority_identity, proof=facts.facts_identity,
                         replacement=expected, shell=a['l2EffectProofFacts']['shellRelation']))
