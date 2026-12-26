from dataclasses import replace
import pytest
from tests.test_l3_pending import sample
from riscv2x86_py import compiler_expression as ast, compiler_operand_type as types
from riscv2x86_py import l3_execution_plan as plan, l3_source_eligibility as source
from riscv2x86_py.l3_property_obligations import analyze, validate
from riscv2x86_py.l3_region_projection import array_projection, frame_projection, validate_projection
from riscv2x86_py.l2_semantic_profile import profile_from_finding, L2PatternKind, _CAPABILITIES
from riscv2x86_py.l2_effect_proof import effect_proof_facts_from_dict


def array(bits, index, write):
    decl = ast.identity('local')
    ids = dict(sourceDigest=ast.identity('source'), functionIdentity=ast.identity('func'))
    name = {16:'unsigned short',32:'unsigned int',64:'unsigned long'}[bits]
    def node(kind, typ, *children, **kwargs):
        d = dict(ids, schemaVersion=ast.SCHEMA, sourceRange=[0,6], kind=kind,
                 valueCategory='lvalue', canonicalType=typ, operation='', declarationIdentity='',
                 literalValue='', children=list(children))
        d.update(kwargs)
        return dict(d, expressionIdentity=ast.identity(d))
    base = node('DeclRefExpr','T [2]',declarationIdentity=decl)
    decay = node('ImplicitCastExpr','T *',base,operation='ArrayToPointerDecay',valueCategory='prvalue')
    expr = node('ArraySubscriptExpr',name,decay,node('IntegerLiteral','int',literalValue=str(index),
                                                    valueCategory='prvalue'))
    t = dict(schemaVersion=types.SCHEMA,canonicalType=name,widthBits=bits,alignmentBytes=bits//8,
             isInteger=True,isPointer=False,isSigned=False,pointeeType='',pointeeWidthBits=0,
             pointeeAlignmentBytes=0,pointeeIsInteger=False,sideEffectFree=True,modifiableLvalue=True,
             qualifiers='',pointeeQualifiers='',expressionRepeatable=True)
    access = 'output' if write else 'input'
    row = dict(operandIndex=0, role='memory_lvalue',access=access,sourceConstraint='=m' if write else 'm',
               expressionIdentity=expr['expressionIdentity'],compilerTypeIdentity=types.compiler_operand_type_from_dict(t).type_identity)
    join = dict(operands=[dict(row,expression=expr,compilerType=t)])
    evaluation = dict(bindings=[dict(row,addressNode=dict(expressionIdentity=expr['expressionIdentity']))],expressionJoin=join)
    fragment = dict(compilerFragmentAuthority=dict(ids,candidate=dict(expressionEvaluation=evaluation)))
    fn = dict(l2OperandBoundary=dict(declarations={decl:dict(canonicalType='T [2]')},parameterDeclarationIds=[]))
    contract = dict(target=[dict(index=0,classes=['memory'],access=access,width=bits)])
    return fragment, fn, contract, 'memory_store' if write else 'memory_load'


@pytest.mark.parametrize('bits',[16,32,64])
@pytest.mark.parametrize('index',[0,1])
@pytest.mark.parametrize('write',[False,True])
def test_arrays(bits,index,write):
    p = array_projection(*array(bits,index,write))
    validate_projection(p)
    assert p['objectBytes']==bits//4
    assert p['accesses']==[dict(kind='store' if write else 'load',offset=index*bits//8,widthBytes=bits//8,operand=0)]
    p['accesses'][0]['offset']=p['objectBytes']
    with pytest.raises(ValueError):
        validate_projection(p)


@pytest.mark.parametrize('change',['bounds','target','direction','stale','parameter','extent'])
def test_reject(change):
    f,fn,c,k = array(32,2 if change=='bounds' else 1,True)
    b=fn['l2OperandBoundary']
    if change=='target': c['target'][0]['width']=64
    if change=='direction': k='memory_load'
    if change=='parameter': b['parameterDeclarationIds']=list(b['declarations'])
    if change=='extent': next(iter(b['declarations'].values()))['canonicalType']='T [3]'
    if change=='stale': f['compilerFragmentAuthority']['sourceDigest']=ast.identity('other')
    with pytest.raises(ValueError):
        array_projection(f,fn,c,k)


def test_frame():
    f,_=sample(write=True)
    p=profile_from_finding(f)
    p=replace(p,pattern_kind=L2PatternKind.COMPOSITE,required_capabilities=tuple(sorted(_CAPABILITIES[L2PatternKind.COMPOSITE])),profile_identity='',
              memory_shape=replace(p.memory_shape,reads=True))
    facts=effect_proof_facts_from_dict(f['approvalArtifact']['l2EffectProofFacts'])
    facts=replace(facts,relations=(replace(facts.relations[0],preserved_properties=tuple(
        'kind memory_coordinates memory_order subject value'.split())),))
    layout=dict(size=16,alignment=16,accesses=[dict(kind=k,block=0,operation=i,operand=i,
                offset=0,width=32,signed=False) for i,k in enumerate(['store','load'])])
    c=dict(privateFrame=dict(source=layout,target=layout))
    validate_projection(frame_projection(c,p,facts))
    layout['accesses'][1]['offset']=4
    with pytest.raises(ValueError):
        frame_projection(c,p,facts)


@pytest.mark.parametrize('branch',[False,True])
def test_discovery_and_execution_are_separate(branch,monkeypatch):
    f,_=sample(branch=branch,read=not branch)
    f['approvalArtifact']['l2FragmentOperandBoundary']=dict(fragmentId='f',programId='p')
    p=profile_from_finding(f)
    profile=replace(p,control_flow_shape=replace(p.control_flow_shape,continuation_count=2 if branch else 0),profile_identity='',memory_shape=replace(p.memory_shape,complete=True,object_relative=not branch))
    projection=None if branch else array_projection(*array(16,1,False))
    monkeypatch.setattr(source,'static_boundary',lambda *args:(ast.identity('r'),ast.identity('a'),profile,projection))
    ob=analyze(f,{},discovery=True)
    validate(ob)
    assert ob['sourceProfileIdentity']==p.profile_identity
    assert [x['dimension'] for x in ob['requiredProperties']]==['control_flow' if branch else 'access_pattern']
    if branch:
        assert len(analyze(f,{})['requiredProperties'])==2
        assert not plan.build([f],{},["control"])["complete"]
    else:
        assert not plan.build([f],{},['memory'])['complete']
