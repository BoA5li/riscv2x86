from types import SimpleNamespace as NS
import subprocess
import pytest

from riscv2x86_py.compiler_local_rmw import scope
from riscv2x86_py.compiler_memory_signature import export
from riscv2x86_py.local_rmw_probe import bind, harness, audit, expected
from riscv2x86_py.l3_trace_support import identity


def fixture(change='', wide=False):
    def ref(x):
        return dict(kind='DeclRefExpr',referencedDecl=dict(id=x))
    def direct(x):
        return x.get('referencedDecl',{}).get('id')
    def var(x,t,init=None):
        return dict(kind='VarDecl',id=x,type=dict(qualType=t),inner=[] if init is None else [init])
    def resolve(t):
        return t.replace('U','unsigned long').replace('W','unsigned int')
    ids = ['a','p','b']
    types = ['U','U *','U']
    decls = [dict(kind='ParmVarDecl',id=k,type=dict(qualType=t)) for k,t in zip(ids,types)]
    obj = var('obj','U' if wide else 'W',ref('a'))
    local = dict(kind='DeclStmt',inner=[obj,var('old','U')])
    slots = ['old','obj','b']
    asm = dict(kind='GCCAsmStmt',inner=[ref(k) for k in slots])
    write = dict(kind='BinaryOperator',opcode='=',inner=[
        dict(kind='UnaryOperator',opcode='*',inner=[ref('p')]),ref('obj')])
    ret = dict(kind='ReturnStmt',inner=[ref('old')])
    body = [local,asm,write,ret]
    if change=='extra':body.insert(2,dict(kind='CallExpr'))
    if change=='pointer':write['inner'][0]['inner']=[ref('a')]
    if change=='wrong-object':write['inner'][1]=ref('old')
    if change=='wrong-result':ret['inner']=[ref('obj')]
    if change=='same-input':obj['inner']=[ref('b')]
    if change=='narrow':obj['inner']=[dict(kind='CStyleCastExpr',castKind='IntegralCast',
                                        type=dict(qualType='unsigned char'),inner=[ref('a')])]
    if change=='static':obj['storageClass']='static'
    if change=='alias':asm['inner'][1]=ref('p')
    if change=='update':write['opcode']='+='
    fn=dict(arity=3,name='changed_name',sourceDigest='s',functionId='f',l2OperandBoundary=dict(
        parameterDeclarationIds=ids,asmOperandDeclarationIds=slots,returnDeclarationId='old'))
    fn['compilerMemoryCallSignature']=export(fn,types,'U',resolve)
    node=dict(inner=decls+[dict(kind='CompoundStmt',inner=body)])
    fn['compilerLocalRmwScope']=scope(node,fn,resolve,lambda n:(7,19),lambda n:n['inner'],direct)
    return fn


@pytest.mark.parametrize('change',['extra','pointer','wrong-object','wrong-result','same-input',
                                   'narrow','static','alias','update'])
def test_outside_scope(change):
    assert fixture(change)['compilerLocalRmwScope'] is None


def contract(bits, op, change=''):
    fn=fixture(wide=bits==64)
    r=fn['compilerLocalRmwScope']
    if change=='export':r['exportParameter']=True
    if change=='slot':r['addressOperand']=2
    if change=='object':r['objectDeclaration']='p'
    if change=='extent':r['asmEnd']=18
    r.pop('scopeIdentity')
    r['scopeIdentity']=identity(r)
    atom=dict(width_bits=bits,rmw_operation=op,address_operand_index=1,value_operand_index=2,
              result_operand_index=0,result_semantics='old_value',memory_object_identity='declared-local:obj')
    widths=dict(inputCarrierWidth=64,resultCarrierWidth=64,resultExtension='sign_extend' if bits==32 else 'identity')
    side=NS(operands=[NS(operand_index=0,declaration_id='old'),NS(operand_index=2,parameter_index=2)],
            memory_objects=[NS(size_bytes=bits//8)],authority_identity='authority')
    return bind(fn,atom,widths,dict(beginOffset=7,endOffset=19),side,{},'old')


@pytest.mark.parametrize('change',['export','slot','object','extent'])
def test_rehashed_binding(change):
    with pytest.raises(ValueError):
        contract(32,'exchange',change)


@pytest.mark.parametrize('bits',[32,64])
@pytest.mark.parametrize('op',['exchange','fetch_add'])
def test_native(tmp_path,bits,op):
    p=contract(bits,op)
    assert p['claimsL3'] is False
    if bits==32:
        assert expected(p,0x1234567880000000,0xffffffff)[0]==0xffffffff80000000
    t='unsigned int' if bits==32 else 'unsigned long'
    signed='int' if bits==32 else 'long'
    src=tmp_path/'probe.c'
    src.write_text(harness(p)+f"""
unsigned long changed_name(unsigned long a,unsigned long *p,unsigned long b){{
    {t} obj=({t})a;
    {t} old=__atomic_{op}_n(&obj,b,__ATOMIC_SEQ_CST);
    *p=obj;
    return ({signed})old;
}}
""".replace('fetch_add_n','fetch_add'))
    exe=tmp_path/'probe'
    subprocess.run(['gcc','-std=gnu11','-O2',src,'-o',exe],check=True)
    stdout=subprocess.check_output([exe],text=True)
    assert audit(p,stdout)==128
    with pytest.raises(ValueError):
        audit(p,stdout.replace('0000000000000000','0000000000000001',1))


def test_public_trace_does_not_relabel_export_pointer(monkeypatch):
    from riscv2x86_py import l3_atomic_spec as api
    from riscv2x86_py.l3_atomic_semantics import OPERATIONS
    fn=fixture()
    p=contract(32,'exchange')
    atom=dict(p['operation'],success_ordering='relaxed',alignment_bytes=4,atomicity_scope='system')
    widths=dict(p['widthRoles'],sourceXlen=64)
    requirements=['sync.compiler-contract','sync.atomic-mechanism','sync.atomic-outcome','sync.ordering-contract']
    obligations=dict(requiredProperties=[dict(dimension=d) for d in ('access_pattern','synchronization')],
                     synchronizationObligations=dict(basisComplete=True,mechanismFamily='atomic-rmw',
                        requiredSubproperties=[dict(propertyId=k) for k in requirements]))
    fragment=dict(id='frag',compilerFragmentAuthority=dict(functionIdentity='f',
                    fragmentBindingKey=dict(beginOffset=7,endOffset=19)))
    finding=dict(fragment=fragment,approvalArtifact=dict(l2AuthoritySidecar={},l2AtomicProofFacts={},
                  rendererSemanticContractId=OPERATIONS['exchange']))
    obj=NS(complete=True,object_id=atom['memory_object_identity'],size_bytes=4,minimum_alignment=4)
    side=NS(producer=NS(producer_binary_digest='digest'),to_dict=lambda:{},memory_objects=[obj],
            operands=[NS(operand_index=0,declaration_id='old'),NS(operand_index=1),
                      NS(operand_index=2,parameter_index=2)],authority_identity='a',
            runtime_contracts=[],ignored_state=[])
    monkeypatch.setattr(api,'analyze',lambda *a:obligations)
    monkeypatch.setattr(api,'validate_atomic_proof_facts',lambda *a:(atom,widths))
    monkeypatch.setattr(api,'l2_authority_sidecar_from_dict',lambda *a:side)
    monkeypatch.setattr(api,'materialize_atomic_authority',lambda *a:side)
    assert api.spec(finding,[fn],_local_probe=True)['claimsL3'] is False
    with pytest.raises(ValueError,match='STACK_ADDRESS_EVIDENCE_REQUIRED'):
        api.spec(finding,[fn])
    obj.object_id='output-pointer'
    with pytest.raises(ValueError,match='OBJECT_DOMAIN_UNSUPPORTED'):
        api.spec(finding,[fn],_local_probe=True)
