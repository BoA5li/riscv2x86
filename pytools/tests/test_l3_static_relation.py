from dataclasses import replace
import pytest
from tests.test_l3_pending import sample
from riscv2x86_py.l2_effect_proof import (effect_proof_facts_from_dict, static_relation_binding)
from riscv2x86_py.l2_authority import effect_relation_set_identity
from riscv2x86_py.l2_lrsc_authority import declared_storage_sign
from riscv2x86_py.l2_semantic_profile import profile_from_finding
from riscv2x86_py.l3_source_eligibility import check_static_effects
from types import SimpleNamespace as NS


@pytest.mark.parametrize('sign', [True, False])
@pytest.mark.parametrize('width', [32, 64])
def test_storage_sign(width, sign):
    typ = NS(is_integer=True, is_signed=sign, width_bits=width)
    b = dict(widthBits=width, signedness='signed' if sign else 'unsigned')
    assert declared_storage_sign(typ,b) == b['signedness']
    for mutation in [dict(widthBits=16),dict(signedness='not_applicable'),
                     dict(signedness='unsigned' if sign else 'signed')]:
        with pytest.raises(ValueError):
            declared_storage_sign(typ,dict(b,**mutation))


@pytest.mark.parametrize('field', ['proofIdentity','constraintsId','planId','rendererContractIdentity',
    'architectureSemanticsPreserved','shellSemanticsPreserved','l2AuthoritySidecar','compilerInterfaceContract'])
def test_binding_replays_join(field):
    f,_ = sample()
    a=f['approvalArtifact']
    a['compilerInterfaceContract']={'contractIdentity':'x'}
    facts=effect_proof_facts_from_dict(a['l2EffectProofFacts'])
    assert static_relation_binding(a,'f') == effect_relation_set_identity('f',[facts.relations[0].approved_relation()])
    assert not static_relation_binding(a,'foreign')
    a[field]=None
    assert not static_relation_binding(a,'f')


@pytest.mark.parametrize('kind', ['read','write','branch','scalar'])
def test_event_proof_scope(kind):
    f,_=sample(**({kind:True} if kind!='scalar' else {}))
    p=profile_from_finding(f)
    facts=effect_proof_facts_from_dict(f['approvalArtifact']['l2EffectProofFacts'])
    with pytest.raises(ValueError):
        check_static_effects(p,facts)
    props={'scalar':'branch_continuation kind value','branch':'branch_condition branch_continuation branch_outcome kind target value'}
    keys=props.get(kind,'kind memory_coordinates memory_order subject value')
    facts=replace(facts,relations=(replace(facts.relations[0],preserved_properties=tuple(keys.split())),))
    if kind in ('read','write'):
        with pytest.raises(ValueError,match='COORDINATES'):
            check_static_effects(p,facts)
        p=replace(p,profile_identity="",memory_shape=replace(p.memory_shape,object_relative=True,complete=True))
    check_static_effects(p,facts)
    with pytest.raises(ValueError):
        check_static_effects(p,replace(facts,target_effects=(replace(facts.target_effects[0],effect_kind='Other'),)))


def test_proved_nop_classification_without_dynamic_sink(monkeypatch):
    from tests.test_l2_zero_operand import VisibilityTests
    from riscv2x86_py import l2_static_contract as static, l2_fragment_execution as execution
    from riscv2x86_py.l2_effect_proof import identity
    from riscv2x86_py.l3_discovery import _classify
    v = VisibilityTests()
    v.setUp()
    frag = vars(v.fragment)
    compiler = frag['compilerFragmentAuthority']
    compiler.pop('authorityIdentity')
    compiler['functionIdentity']='fn'
    compiler['authorityIdentity']=identity(compiler)
    a=static.finalize(v.stage(),v.fragment,'__asm__ volatile ("c.nop");',v.text)
    f,_=sample()
    p=profile_from_finding(f)
    p=replace(p,fragment_id='frag',profile_identity='',
              operand_shape=replace(p.operand_shape,input_count=0,output_count=0),
              memory_shape=replace(p.memory_shape,complete=True))
    proof=effect_proof_facts_from_dict(f['approvalArtifact']['l2EffectProofFacts'])
    rel=replace(proof.relations[0],preserved_properties=('branch_continuation','kind','value'))
    proof=replace(proof,fragment_id='frag',plan_identity='p',relations=(rel,))
    b=execution.FragmentOperandBoundary('program','fn','frag',(),(),(),(),False,('no-dynamic-sink',))
    monkeypatch.setattr(execution,'materialize_fragment_execution_authority',
                        lambda *args:({'frag':b},None,None))
    a.update(l2EffectProofFacts=proof.to_dict(),proofIdentity=proof.proof_identity,
             rendererContractIdentity='renderer',architectureSemanticsPreserved=True,
             l2SemanticProfileIdentity=p.profile_identity,l2FragmentOperandBoundary=b.to_dict(),
             l2ProgramExecutionAuthority=execution.ProgramExecutionAuthority(
                 'program','fn',('frag',),identity('graph'),'inconclusive',False,('no-dynamic-sink',)).to_dict(),artifactVersion='phase6-approval-v1')
    f.update(approvalArtifact=a,fragment=frag,sourceDigest='src',suggestedReplacement=v.text,
             l2SemanticProfile=p.to_dict())
    artifact=dict(proof_identity=proof.proof_identity,effect_relation_set_identity=static_relation_binding(a,'frag'))
    item=dict(finding=f,compilerFunctions=[dict(functionId='fn',sourceDigest='src')],translationArtifact=artifact)
    assert _classify(item)[1]==[]
    artifact['effect_relation_set_identity']=identity('wrong')
    with pytest.raises(ValueError,match='PROOF_MISMATCH'):
        _classify(item)


def test_static_archive_no_execution_authority(tmp_path):
    from tests.test_translation_attempt import _finding, TranslationOutcome
    from riscv2x86_py.translation_attempt import (terminal_attempt_from_finding,
        save_translation_attempt_archive, load_translation_attempt_archive)
    from riscv2x86_py.translation_artifact_binding import translation_artifact_from_approval
    finding=_finding(TranslationOutcome.EMITTED)
    a=finding.approvalArtifact
    raw=sample()[0]['approvalArtifact']['l2EffectProofFacts']
    proof=replace(effect_proof_facts_from_dict(raw),fragment_id=finding.fragment.id,
                  plan_identity=a['planId'],constraint_identity=a['constraintsId'])
    a.update(proofIdentity=proof.proof_identity,rendererContractIdentity=proof.renderer_contract_identity,
             sourceFragmentId=finding.fragment.id, compilerInterfaceContract={'contractIdentity':'x'},
             architectureSemanticsPreserved=True,shellSemanticsPreserved=True,l2EffectProofFacts=proof.to_dict())
    attempt=terminal_attempt_from_finding(finding,0)
    assert attempt.effect_relation_set_identity and not attempt.l2_authority_complete
    path=tmp_path/'archive.json'
    saved=save_translation_attempt_archive([attempt],path)
    assert saved == load_translation_attempt_archive(path)
    art=translation_artifact_from_approval(attempt,a)
    assert art.effect_relation_set_identity==attempt.effect_relation_set_identity
    assert not art.l2_authority_identity and not art.l2_authority_complete
    a['l2EffectProofFacts']=replace(proof,relations=(replace(proof.relations[0],relation_id='other'),)).to_dict()
    with pytest.raises(ValueError,match='static effect relation binding mismatch'):
        translation_artifact_from_approval(attempt,a)
