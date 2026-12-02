from copy import deepcopy
import pytest
from riscv2x86_py import l1_machine_relation as relation
from .test_phase228_l1_objects_and_reuse import pointer_interface
from .test_phase227_l1_machine_relation import interface,rv,branch
from .test_phase217_machine_prerequisites import native


def domain(*,objects=None,bindings=None,preconditions=None):
    return {'schemaVersion':'riscv2x86.l1-object-entry-contract.v2','objects':objects or [],
            'bindings':bindings or [],'preconditions':preconditions or []}


def scalar_range(index,lo,hi):
    return [{'ge':[{'argument':index},{'constant':lo}]},{'le':[{'argument':index},{'constant':hi}]}]


def test_symbolic_loop_domain_uses_typed_predicates_not_observed_samples(tmp_path):
    # t0=a0; a0=0; while(t0!=0){a0++;t0--;};return a0.
    code='9302050013050000'+branch(5,0,16)+'130515009382f2ff'+branch(5,0,-8,1)+'67800000'
    result=relation.prove(rv(code),native(tmp_path,'mov %rdi,%rax\nret'),interface(),
                          object_contract=domain(preconditions=scalar_range(0,0,5)))
    assert result['status']=='verified',result
    assert not result['allInputBitPatternsChecked']
    assert result['declaredInputDomainChecked']


def object_row(*,size=8,initialized=False,observable=True):
    return {'objectId':'buffer','bytes':size,'alignment':8,'writable':True,
            'initialized':initialized,'observable':observable}


def entry(row,preconditions=None):
    return domain(objects=[row],bindings=[{'parameterIndex':0,'objectId':'buffer','offsetBytes':0}],
                  preconditions=preconditions)


def test_uninitialized_output_must_be_written_before_read(tmp_path):
    value=pointer_interface(2,void=True)
    result=relation.prove(rv('2330b50067800000'),native(tmp_path,'mov %rsi,(%rdi)\nret'),value,
                          object_contract=entry(object_row()))
    assert result['status']=='verified',result
    other=tmp_path/'read';other.mkdir()
    result=relation.prove(rv('0335050067800000'),native(other,'mov (%rdi),%rax\nret'),pointer_interface(),
                          object_contract=entry(object_row()))
    assert result['status']=='inconclusive' and result['reasonCodes']==['L1_PUBLIC_OBJECT_READ_BEFORE_INITIALIZATION']


def test_scratch_final_contents_can_differ_only_when_declared_unobservable(tmp_path):
    value=pointer_interface(2,void=True)
    result=relation.prove(rv('2330b50067800000'),native(tmp_path,'ret'),value,
                          object_contract=entry(object_row(observable=False)))
    assert result['status']=='verified',result
    row=object_row(initialized=True)
    result=relation.prove(rv('2330b50067800000'),native_for(tmp_path/'other','ret'),value,object_contract=entry(row))
    assert result['status']=='failed',result


def native_for(path,body):path.mkdir();return native(path,body)


def test_variable_object_size_requires_declared_bounds_not_silent_truncation(tmp_path):
    value=pointer_interface(2,void=True)
    row=object_row(size={'multiply':[{'argument':1},{'constant':8}]},initialized=True)
    source=rv('67800000');target=native(tmp_path,'ret')
    result=relation.prove(source,target,value,object_contract=entry(row,scalar_range(1,1,4)))
    assert result['status']=='verified',result
    result=relation.prove(source,target,value,object_contract=entry(row))
    assert result['status']=='inconclusive' and result['reasonCodes']==['L1_OBJECT_SIZE_BOUND_NOT_PROVED']


def test_empty_domain_never_verifies(tmp_path):
    result=relation.prove(rv('1305050067800000'),native(tmp_path,'mov %rdi,%rax\nret'),interface(),
        object_contract=domain(preconditions=scalar_range(0,4,2)))
    assert result['status']=='inconclusive' and result['reasonCodes']==['L1_ENTRY_CONTRACT_UNSATISFIABLE']
