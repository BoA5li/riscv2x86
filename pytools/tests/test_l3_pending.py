"""Partial source evidence may require work, never authorize an experiment."""
from types import SimpleNamespace as NS
import pytest
from riscv2x86_py import l2_semantic_profile as shapes, l2_effect_proof as proof
from riscv2x86_py.l3_pending import pending_profile
from riscv2x86_py.l3_intent_requirements import _hash, classify_l3_requirements, parse_l3_requirement_manifest
from riscv2x86_py.atomic_memory_binding import model_binding_diagnostics


def sample(read=False, write=False, branch=False, atomic=False):
    kind = (shapes.L2PatternKind.ATOMIC if atomic else shapes.L2PatternKind.ASM_GOTO if branch
            else shapes.L2PatternKind.MEMORY_LOAD if read else shapes.L2PatternKind.MEMORY_STORE if write
            else shapes.L2PatternKind.SCALAR)
    p = shapes.L2FragmentSemanticProfile('f',kind,shapes.L2OperandShape(1,1,0,True),
        shapes.L2ControlFlowShape(branch,False,False,False,False,0,True),
        shapes.L2MemoryShape(read,write,atomic,False,False),
        shapes.L2OrderingShape(False,False,True,True),shapes.L2PrivilegedShape(False,False,False,True),
        shapes.L2InternalStateShape(False,False,True,True),'test',tuple(sorted(shapes._CAPABILITIES[kind])))
    artifact = NS(fragment_id='f', proof_identity=_hash('p'), translation_plan_id='plan', constraint_id='c',
                  l2_semantic_profile_identity=p.profile_identity, effect_relation_set_identity='')
    effect = ('AtomicReadModifyWrite' if atomic else 'ControlTransfer' if branch else
              'ReadMemory' if read else 'WriteMemory' if write else 'ScalarResult')
    facts = proof.L2EffectProofFacts('f',artifact.proof_identity,'plan','c','renderer',
        (proof.SourceEffectFact('s',effect,'subject',True),),
        (proof.TargetEffectFact('t',effect,'subject',True),),
        (proof.EffectRelationFact('r','s',('t',),'exact',('kind',),(),'','',True),),
        proof.ShellRelationFact((),(),(),(),True,True,True,True,True,True),True)
    approval = dict(l2EffectProofFacts=facts.to_dict(),proofIdentity=artifact.proof_identity,
                    l2SemanticProfileIdentity=p.profile_identity,proofStatus='approved',
                    architectureSemanticsPreserved=True,shellSemanticsPreserved=True,
                    planId='plan',constraintsId='c',rendererContractIdentity='renderer')
    return dict(fragment={'id':'f'},translationOutcome='emitted',approvalArtifact=approval,
                l2SemanticProfile=p.to_dict()),artifact


@pytest.mark.parametrize('kwargs,expected', [
    ({'read':True},['memory.fragment-access']),({'write':True},['memory.fragment-access']),
    ({'branch':True},['control.fragment-events']),
    ({'branch':True,'atomic':True},['control.fragment-events','memory.fragment-access','synchronization.fragment-events']),
    ({},[])])
def test_pending_manifest(kwargs,expected):
    f,a = sample(**kwargs)
    profile = pending_profile(f,a)
    assert not profile['complete'] and not profile['approvedTargetRelationIdentity']
    assert profile['producer']['proofIdentity']==a.proof_identity
    f['l3IntentProfile']=profile
    m = classify_l3_requirements({'findings':[f]})
    row, = parse_l3_requirement_manifest(m.to_dict()).requirements
    assert row['eligibilityStatus']=='inconclusive'
    assert [p['propertyId'] for p in row['requiredProperties']]==expected


@pytest.mark.parametrize('field',['fragment_id','constraint_id','translation_plan_id','proof_identity',
                                  'l2_semantic_profile_identity','effect_relation_set_identity'])
def test_foreign_binding(field):
    f,a=sample(read=True)
    setattr(a,field,_hash('other'))
    assert not pending_profile(f,a)['requiredProperties']


def test_sequence_binding_uses_object_not_amo_carrier():
    obj=NS(memory_object_identity='o',byte_offset=0,provenance_known=True)
    slot=NS(kind=NS(value='memory'),source_operand_index=3,width_bits=64,address=obj)
    model=NS(atomic=NS(present=True),operands=NS(operands=[slot]),
             lrsc_sequence=NS(memory_operand_index=3,memory_width_bits=64,memory_object_identity='o'))
    assert model_binding_diagnostics('f',model)==[]
    obj.byte_offset=8
    assert model_binding_diagnostics('f',model)[0]['reasonCode']=='L2_LRSC_MEMORY_BINDING_MISMATCH'


def test_rejected_demand_is_neither_eligible_nor_executed():
    from riscv2x86_py.l3_coverage import summarize_l3_case, merge_l3_coverage
    f,a=sample(write=True)
    f['l3IntentProfile']=pending_profile(f,a)
    manifest=classify_l3_requirements({'findings':[f]}).to_dict()
    case=summarize_l3_case({'translationEvaluationLink':{'l3Requirements':manifest}},[])
    batch=merge_l3_coverage([{'l3Coverage':case}])
    assert batch['prerequisiteBlockedPropertyCounts']=={'memory.fragment-access':1}
    assert batch['uninvokedPropertyCounts']=={}
    assert not any(batch['counts'][k] for k in ('eligibility','attempted','completeExecution','intentClassification'))


def test_changed_effect_facts_are_not_source_authority():
    f,a=sample(read=True)
    f['approvalArtifact']['l2EffectProofFacts']['sourceEffects'][0]['logicalSubject']='foreign'
    assert not pending_profile(f,a)['requiredProperties']


def test_discovery_preserves_demand_on_late_refusal(monkeypatch):
    from riscv2x86_py import l3_discovery
    f,a=sample(branch=True)
    f['sourceDigest']=_hash('src')
    a.effect_relation_set_identity=_hash('rel')
    def reject(*args):
        raise ValueError('MISSING_BOUNDARY')
    monkeypatch.setattr(l3_discovery,'analyze',reject)
    request=dict(schemaVersion='riscv2x86.l3-intent-producer-request.v1',
                 candidates=[dict(finding=f,translationArtifact=vars(a),compilerFunctions=[])],
                 producerIdentity=_hash('producer'),sourceDigest=f['sourceDigest'])
    result=l3_discovery.produce(dict(request,requestIdentity=_hash(request)))
    profile,=result['profiles']
    assert not profile['complete'] and profile['intentKind']=='unknown'
    assert [p['propertyId'] for p in profile['requiredProperties']]==['control.fragment-events']
    assert result['dispositions'][0]['status']=='prerequisites_missing'


@pytest.mark.parametrize('fault',['','stale','width','constraint','carrier','slot','sign'])
def test_lrsc_local_declaration_without_expression_evaluation(monkeypatch, fault):
    from riscv2x86_py import l2_lrsc_authority as route, compiler_operand_type as types
    from riscv2x86_py import memory_address_projection as projection
    from riscv2x86_py.l2_authority import L2_AUTHORITY_SIDECAR_SCHEMA
    f,_=sample(atomic=True)
    op=dict(operandIndex=0,complete=True,widthBits=32,signedness='unsigned',declarationIdentity='decl',valueNodeIdentity=_hash('v'),access='read_write')
    carrier=dict(operandIndex=0,carrierKind='integer',declarationIdentity='decl')
    candidate=dict(closureIdentity='closure',operandBindings=[op],operandCarriers=[carrier])
    # Exercise the real decoder. A module imported during materialization may
    # retain a direct reference to a monkeypatched decoder after teardown.
    scalar = dict(schemaVersion=types.SCHEMA, canonicalType='unsigned int',
                  widthBits=32, alignmentBytes=4, isInteger=True, isPointer=False,
                  isSigned=False, pointeeType='', pointeeWidthBits=0,
                  pointeeAlignmentBytes=0, pointeeIsInteger=False,
                  sideEffectFree=True, modifiableLvalue=True, qualifiers='',
                  pointeeQualifiers='', expressionRepeatable=True)
    compiler=dict(candidate=candidate,authorityIdentity='compiler',functionIdentity='fn',
                  sourceDigest='src',compilerTypeBindings={'0':{'compilerType':scalar}})
    gnu={'constraint':'+A'}
    f['fragment'].update(compilerFragmentAuthority=compiler,inputs=[],outputs=[gnu])
    obj=dict(objectIdentity='object',objectSizeBytes=4,provenAlignmentBytes=4,
             bindingOrigin='local',aliasDomainIdentity='alias')
    binding=dict(memoryOperandIndex=0,operandBindings=[op],compilerAuthorityIdentity='compiler',
                 compilerClosureIdentity='closure',memoryAddressProjection={'offsetBytes':0},memoryObjectBinding=obj)
    f['translationRuntimeFacts']={'lrscSequenceEvidence':{'binding':binding}}
    fn=dict(functionId='fn',sourceDigest='src',l2OperandBoundary=dict(parameterDeclarationIds=[],
            declarations={'decl':{'name':'obj'}}))
    atom=dict(address_operand_index=0,width_bits=32,memory_object_identity='object')
    monkeypatch.setattr(route,'validate',lambda f:(atom,{},NS(lrsc_sequence=NS(memory_operand_index=0))))
    monkeypatch.setattr(projection,'project_declared_local',lambda *args:{'offsetBytes':0})
    if fault=='stale':binding['memoryAddressProjection']={'offsetBytes':4}
    if fault=='width':atom['width_bits']=64
    if fault=='constraint':gnu['constraint']='=A'
    if fault=='carrier':carrier['declarationIdentity']='another'
    if fault=='slot':carrier['operandIndex']=1
    if fault=='sign':op['signedness']='signed'
    failures=[]
    result=route.materialize(f,[fn],_hash('frontend'),failure_details=failures)
    if fault:
        assert result is None and failures[0]['exceptionType']=='ValueError'
    else:
        assert not failures, failures
        assert result.schema_version==L2_AUTHORITY_SIDECAR_SCHEMA
        assert result.operands[0].declaration_id=='decl'
        assert result.operands[0].signedness=='unsigned'


@pytest.mark.parametrize('standard',[True,False])
def test_ingress_refusal_without_producer_execution(tmp_path,monkeypatch,standard):
    import json
    from riscv2x86_py import l3_intent_ingress as ingress, l3_discovery
    from riscv2x86_py import mechanism_route_checks, translation_attempt, translation_artifact_binding
    f,a=sample(write=True)
    report=tmp_path/'report.json'
    report.write_text(json.dumps({'findings':[f]}))
    manifest=tmp_path/'manifest.json'
    manifest.write_text(json.dumps(dict(reviewBasis=l3_discovery.POLICY if standard else 'other',
        command=['python','-m','riscv2x86_py.l3_discovery'],sourceDigest=_hash('src'))))
    monkeypatch.setattr(ingress,'validate_manifest',lambda *args:None)
    monkeypatch.setattr(translation_attempt,'load_translation_attempt_archive',lambda *args:None)
    monkeypatch.setattr(translation_artifact_binding,'artifacts_from_report',lambda *args:{'finding:0:f':a})
    monkeypatch.setattr(mechanism_route_checks,'compiler_bound_finding',lambda *args:(f,{}))
    data=ingress.produce_intents(tmp_path/'src.c',report,manifest)
    row,=classify_l3_requirements(data).requirements
    assert row['eligibilityStatus']=='inconclusive'
    assert bool(row['requiredProperties']) is standard
    assert 'l3.intent.effect-relation-required' in row['reasonCodes']
    assert not json.loads((tmp_path/'report.json.l3-intent-production.json').read_text())['producerInvoked']
