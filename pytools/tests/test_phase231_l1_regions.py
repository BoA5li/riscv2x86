from copy import deepcopy
import pytest
from riscv2x86_py import l1_machine_relation as relation
from riscv2x86_py import l1_api_entry_contracts as entries
from riscv2x86_py import native_captured_deployment as d
from .test_phase228_l1_objects_and_reuse import pointer_interface
from .test_phase227_l1_machine_relation import rv
from .test_phase217_machine_prerequisites import native
from .test_native_original_api import native_pair, selected


def contract(modes):
    return {'schemaVersion':'riscv2x86.l1-object-entry-contract.v3',
        'objects':[{'objectId':'allocation','bytes':8*len(modes),'alignment':8,
                    'initialized':True,'writable':True}],
        'bindings':[{'parameterIndex':0,'objectId':'allocation','offsetBytes':0}],
        'preconditions':[], 'regions':[{'objectId':'allocation','offsetBytes':8*i,'bytes':8,'mode':mode}
                                        for i,mode in enumerate(modes)]}


def test_same_allocation_output_and_scratch_are_projected_by_region(tmp_path):
    source=rv('2330b5002334b50067800000')
    target=native(tmp_path,'mov %rsi,(%rdi)\nmovq $0,8(%rdi)\nret')
    result=relation.prove(source,target,pointer_interface(2,void=True),object_contract=contract(['output','scratch']))
    assert result['status']=='verified',result
    assert result['declaredRegionEffectsVerified'] and not result['publicObjectFinalBytesVerified']
    c=contract(['output','output'])
    assert relation.prove(source,target,pointer_interface(2,void=True),object_contract=c)['status']=='failed'


def test_both_sides_same_wrong_preservation_is_a_counterexample(tmp_path):
    source=rv('2330b50067800000');target=native(tmp_path,'mov %rsi,(%rdi)\nret')
    result=relation.prove(source,target,pointer_interface(2,void=True),object_contract=contract(['preserve']))
    assert result['status']=='failed' and result['reasonCodes']==['L1_FUNCTION_PRESERVATION_COUNTEREXAMPLE:source']


def test_overlap_and_uncovered_bytes_are_not_silently_discarded(tmp_path):
    source=rv('67800000');target=native(tmp_path,'ret');value=pointer_interface(2,void=True)
    c=contract(['output','scratch']);c['regions'].pop()
    result=relation.prove(source,target,value,object_contract=c)
    assert result['reasonCodes']==['L1_REGION_COVERAGE_REQUIRED']
    c=contract(['output']);c['regions'].append(dict(c['regions'][0],mode='scratch'))
    result=relation.prove(source,target,value,object_contract=c)
    assert result['reasonCodes']==['L1_REGION_OVERLAP']


def test_original_api_projection_is_reused_by_entry_producer(native_pair):
    import json
    spec,request,_,root,project=native_pair
    selection,_,_=selected();value=d.read(request)
    domain=value['domain'];domain['schemaVersion']='riscv2x86.native-api-domain.v2'
    domain['sourceDigest']=selection['sourceDigest']
    domain['regions']=[{'argument':0,'offsetElements':{'constant':0},'lengthElements':{'constant':1},'mode':'preserve'}]
    request.write_text(json.dumps(value))
    _,result=entries.derive(d.snapshot(request),project['projectEvaluationIdentity'],{selection['functionBindingIdentity']:selection})
    assert result[0]['schemaVersion'].endswith('.v3')
    assert result[0]['regions']==[{'objectId':'buffer','offsetBytes':0,'bytes':8,'mode':'preserve'}]
    assert 'observable' not in result[0]['objects'][0]
