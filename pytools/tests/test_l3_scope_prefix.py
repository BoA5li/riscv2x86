import pytest
from riscv2x86_py.compiler_continuation_sites import atomic_function_scope
from riscv2x86_py.l3_control_spec import scope_matches_region


def scope(typ='unsigned long', change=''):
    parm=dict(kind='ParmVarDecl',id='a',type=dict(qualType=typ))
    ref=dict(kind='DeclRefExpr',referencedDecl=dict(kind='ParmVarDecl',id='a'))
    discard=dict(kind='CStyleCastExpr',castKind='ToVoid',inner=[ref])
    body=[discard,dict(kind='GCCAsmStmt'),dict(kind='ReturnStmt')]
    if change=='foreign': ref['referencedDecl']['id']='foreign'
    if change=='call': ref['kind']='CallExpr'
    if change=='inc': ref['kind']='UnaryOperator'
    if change=='write': body.insert(2,dict(kind='BinaryOperator',opcode='='))
    if change=='early': body=[discard,body[-1],body[1]]
    if change=='local': ref['referencedDecl']['kind']='VarDecl'
    if change=='repeat': body.insert(0,discard)
    if change=='implicit': discard['inner']=[dict(kind='ImplicitCastExpr',castKind='LValueToRValue',inner=[ref])]
    if change=='duplicate': body.insert(1,body[1])
    fn=dict(inner=[parm,dict(kind='CompoundStmt',inner=body)])
    return atomic_function_scope(fn,source_digest='s',function_identity='fn',
           source_range=lambda n:(10,20),type_resolver=lambda t:t.replace('Alias','unsigned long'))


@pytest.mark.parametrize('typ',['unsigned long','Alias *','Alias','int'])
@pytest.mark.parametrize('change',['','repeat','implicit'])
def test_inert(typ,change):
    evidence=scope(typ,change)
    assert scope_matches_region(evidence,dict(beginOffset=10,endOffset=20))
    for b,e in [(11,20),(10,21),(True,20),(10,20.0)]:
        assert not scope_matches_region(evidence,dict(beginOffset=b,endOffset=e))


@pytest.mark.parametrize('typ',['volatile Alias','_Atomic(int)','Alias *volatile','unknown'])
def test_qualified(typ):
    assert scope(typ) is None


@pytest.mark.parametrize('change',['foreign','call','inc','write','early','local','duplicate'])
def test_effects(change):
    assert scope(change=change) is None
