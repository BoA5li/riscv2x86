"""Proof-wide query reuse and exact bounded encodings, never test-name rules."""
import time
import pytest
import z3
from riscv2x86_py import l1_machine_relation as relation
from riscv2x86_py.l1_contract_expressions import expression
from riscv2x86_py.l1_object_memory import Memory
from .test_phase227_l1_machine_relation import interface,rv
from .test_phase217_machine_prerequisites import native


def test_decisions_reused_only_inside_one_proof_and_unknown_not_cached(monkeypatch):
    calls=[]; check=z3.Solver.check
    def counted(solver):calls.append(1);return check(solver)
    monkeypatch.setattr(z3.Solver,'check',counted)
    x=z3.BitVec('value',64); engine=relation.QueryEngine(time.monotonic()+10)
    for _ in range(20):assert engine(x==3,phase='test')
    assert not engine(z3.And(x==3,x==4),phase='test')
    assert len(calls)==2
    assert relation.QueryEngine(time.monotonic()+10)(x==3,phase='independent')
    assert len(calls)==3
    monkeypatch.setattr(z3.Solver,'check',lambda solver:z3.unknown)
    unknown=relation.QueryEngine(time.monotonic()+10)
    for _ in range(2):
        with pytest.raises(relation.Unsupported) as failure:unknown(x==7,phase='unknown-test')
        assert failure.value.solver_diagnostic['phase']=='unknown-test'
    assert unknown.decisions=={}
    engine.deadline=time.monotonic()-1
    with pytest.raises(relation.Unsupported,match='TIME_BUDGET'):engine(x==3,phase='expired-hit')


@pytest.mark.parametrize('signed',[False,True])
@pytest.mark.parametrize('op',['eq','ne','lt','le','gt','ge'])
def test_integer_comparison_lowering_equivalent_for_all_byte_patterns(signed,op):
    arg=z3.BitVec('arg',8); value={'parameters':[{'kind':'integer','signed':signed}]}
    for constant in (-129,-128,-1,0,1,127,128,255,256):
        for reverse in (False,True):
            nodes=[{'argument':0},{'constant':constant}]
            if reverse:nodes.reverse()
            actual=expression({op:nodes},[arg],value)
            number=z3.BV2Int(arg,is_signed=signed);a,b=(constant,number) if reverse else (number,constant)
            expected={'eq':lambda:a==b,'ne':lambda:a!=b,'lt':lambda:a<b,
                      'le':lambda:a<=b,'gt':lambda:a>b,'ge':lambda:a>=b}[op]()
            solver=z3.Solver();solver.set(timeout=2000);solver.add(actual!=expected)
            assert solver.check()==z3.unsat,(signed,op,constant,reverse)


def test_compound_mathematical_arithmetic_is_not_machine_wraparound():
    arg=z3.BitVec('arg',64); value={'parameters':[{'kind':'integer','signed':False}]}
    actual=expression({'gt':[{'add':[{'argument':0},{'constant':1}]},{'constant':2**64-1}]},[arg],value)
    assert z3.is_true(z3.simplify(z3.substitute(actual,(arg,z3.BitVecVal(2**64-1,64)))))


def test_constant_object_access_preserves_empty_and_last_byte_bounds():
    memory=object.__new__(Memory);memory.sizes={'buffer':z3.IntVal(8)}
    for width in (1,2,4,8,16):
        for offset in (0,1,4,7,8,2**64-1):
            actual=z3.simplify(memory.contains('buffer',z3.BitVecVal(offset,64),width))
            assert z3.is_true(actual)==(offset+width<=8)


def test_unknown_diagnostic_reaches_original_function_result(tmp_path,monkeypatch):
    source=rv('1305050067800000');target=native(tmp_path,'mov %rdi,%rax\nret')
    monkeypatch.setattr(z3.Solver,'check',lambda solver:z3.unknown)
    result=relation.prove(source,target,interface())
    assert result['status']=='inconclusive' and not result['functionRelationVerified']
    assert result['solverDiagnostic']['phase']=='source-execution'
    assert 'reasonUnknown' in result['solverDiagnostic']


def test_reuse_key_preserves_symbol_sorts_and_contexts():
    engine=relation.QueryEngine(time.monotonic()+10)
    a,b=z3.Ints('same_a same_b')
    integer=a==b
    a,b=z3.Reals('same_a same_b')
    real=a==b
    assert integer.sexpr()==real.sexpr()
    assert engine(integer,phase='integer')
    assert engine(real,phase='real')
    assert len(engine.decisions)==2
    context=z3.Context()
    a,b=z3.Ints('same_a same_b',ctx=context)
    assert not engine(z3.And(a<b,b<a+1),phase='other-context')
