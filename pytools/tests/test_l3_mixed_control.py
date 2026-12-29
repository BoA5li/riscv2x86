import pytest
import subprocess
from types import SimpleNamespace as NS
from riscv2x86_py import l3_control_binding as binding, l3_control_spec as control
from riscv2x86_py.compiler_memory_signature import export
from riscv2x86_py.compiler_value_flow import identity


def fixture(change=''):
    ids=[identity(i) for i in range(3)]
    fn=dict(arity=3,sourceDigest=identity('s'),functionId=identity('f'),
            l2OperandBoundary=dict(parameterDeclarationIds=ids))
    params=['unsigned long','unsigned long','unsigned long *']
    fn['compilerMemoryCallSignature']=export(fn,params,'unsigned long',str)
    decls=[dict(kind='ParmVarDecl',id=str(i),type=dict(qualType=t)) for i,t in enumerate(params)]
    refs=[dict(kind='DeclRefExpr',referencedDecl=dict(kind='ParmVarDecl',id=str(i))) for i in range(3)]
    discard=dict(kind='CStyleCastExpr',castKind='ToVoid',inner=[refs[2]])
    ret=lambda i:dict(kind='ReturnStmt',extent=(i,i+3),inner=[dict(kind='IntegerLiteral')])
    asm=dict(kind='GCCAsmStmt',inner=refs[:2],extent=(10,20))
    tail=[ret(22),dict(kind='LabelStmt',name='chosen',inner=[ret(40)])]
    if change=='read':tail[0]['inner']=[refs[2]]
    if change=='pointer':asm['inner'][1]=refs[2]
    if change=='write':tail.insert(0,dict(kind='BinaryOperator'))
    if change=='jump':
        fn['compilerAtomicFunctionScope']={'scope':'single_asm_no_other_memory_or_control_effects'}
        tail=[ret(22)]
    node=dict(inner=decls+[dict(kind='CompoundStmt',inner=[discard,asm,*tail])])
    fn['compilerControlRegion']=binding.region(node,fn,lambda n:n['extent'],lambda n:n['inner'],
                                              lambda n:n['referencedDecl']['id'],str)
    bindings=[dict(operandIndex=i,access='input',widthBits=64,declarationIdentity=d) for i,d in enumerate(ids[:2])]
    frag=dict(inputs=[{},{}],compilerFragmentAuthority=dict(fragmentBindingKey=dict(beginOffset=10,endOffset=20),
                                                            candidate=dict(operandBindings=bindings)))
    return fn,frag


@pytest.mark.parametrize('kind',['eq','ne','jump'])
def test_native_mixed(tmp_path,kind):
    fn,frag=fixture(kind)
    call=control.signature(fn)
    if kind=='jump':
        pred=None
    else:
        facts=NS(condition_kind=kind,lhs_binding='operand:0',rhs_binding='operand:1',taken_label_identity='chosen')
        pred=binding.predicate(facts,binding.checked(fn),frag,fn)
    plan=control.samples(dict(predicate=pred,specIdentity=identity(kind)),call)
    src=tmp_path/'test.c'
    expr={'eq':'a==b','ne':'a!=b','jump':'a'}[kind]
    src.write_text(control.harness('example',call,plan)+
                   'unsigned long example(unsigned long a,unsigned long b,unsigned long *p){if(!p || *p) __builtin_trap();return '+expr+';}')
    exe=tmp_path/'test'
    subprocess.run(['gcc','-std=gnu11','-O2',src,'-o',exe],check=True)
    token='a'*64
    rows=control.parse_samples(subprocess.check_output([exe,token],text=True),token,plan)
    assert len(rows)==(5 if kind=='jump' else 25)
    for row in rows:
        a,b,p=map(lambda x:int(x,16),row['inputs'])
        assert p==0 and int(row['value'],16)=={'eq':a==b,'ne':a!=b,'jump':a}[kind]


@pytest.mark.parametrize('change',['read','pointer','write'])
def test_outside_domain(change):
    fn,_=fixture(change)
    assert fn['compilerControlRegion'] is None
    with pytest.raises(ValueError):
        control.signature(fn)


@pytest.mark.parametrize('change',['label','rhs','location','declaration','condition'])
def test_predicate_binding(change):
    fn,frag=fixture()
    facts=NS(condition_kind='eq',lhs_binding='operand:0',rhs_binding='operand:1',taken_label_identity='chosen')
    if change=='rhs':facts.rhs_binding='operand:0'
    if change=='condition':facts.condition_kind='unknown'
    if change=='label':facts.taken_label_identity='other'
    if change=='location':frag['compilerFragmentAuthority']['fragmentBindingKey']['beginOffset']=7
    if change=='declaration':frag['compilerFragmentAuthority']['candidate']['operandBindings'][0]['declarationIdentity']='changed'
    with pytest.raises(ValueError):
        binding.predicate(facts,binding.checked(fn),frag,fn)


@pytest.mark.parametrize('change',['duplicate','extra','position','boolean'])
def test_rehashed_call_rejected(change):
    fn,_=fixture()
    call=control.signature(fn)
    if change=='duplicate':
        call['parameters'][1]['declarationIdentity']=call['parameters'][0]['declarationIdentity']
    if change=='extra':call['unchecked']=True
    if change=='position':call['inertPointers']=[0]
    if change=='boolean':call['inertPointers']=[True]
    call.pop('signatureIdentity')
    call['signatureIdentity']=identity(call)
    with pytest.raises(ValueError):
        binding.validate(call)


@pytest.mark.parametrize('kind',['signed_lt','signed_le','unsigned_lt','unsigned_le'])
@pytest.mark.parametrize('reverse',[False,True])
def test_ordered_goto(kind,reverse):
    from riscv2x86_py.l3_control_machine import condition, value_of
    fn,frag=fixture()
    facts=NS(condition_kind=kind,lhs_binding='operand:'+str(int(reverse)),
             rhs_binding='operand:'+str(int(not reverse)),taken_label_identity='chosen')
    p=binding.predicate(facts,binding.checked(fn),frag,fn)
    plan=control.samples(dict(predicate=p,specIdentity=identity(kind)),control.signature(fn))
    for row in ([0,0],[1,2],[2,1],[0,1<<63],[1<<63,0]):
        a,b=row[::-1] if reverse else row
        if kind.startswith('signed'):
            a,b=(v-(1<<64) if v>=1<<63 else v for v in (a,b))
        assert condition(p['kind'],value_of(p['left'],row),value_of(p['right'],row)) == (
            a<b if kind.endswith('lt') else a<=b)
    assert len(plan['inputs'])==25
