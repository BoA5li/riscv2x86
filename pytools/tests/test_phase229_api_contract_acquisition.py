import pytest
from riscv2x86_py import l1_api_entry_contracts as contracts
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_l1_function_proofs as proofs
from riscv2x86_py import native_original_api as original
from riscv2x86_py import native_api_contract as api
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import program_machine_inventory as machine
from riscv2x86_py import l1_machine_relation as relation
from .test_native_original_api import native_pair, selected
from .test_phase227_original_l1_proofs import scalar_project
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured


def test_existing_api_domain_becomes_typed_entries_without_new_test_inputs(native_pair):
    spec_path,request_path,_,root,spec=native_pair
    selection,_,_=selected()
    binding,entries=contracts.derive(d.snapshot(request_path),spec['projectEvaluationIdentity'],
                                    {selection['functionBindingIdentity']:selection})
    assert binding==selection['functionBindingIdentity'] and len(entries)==1
    assert entries[0]['objects'][0]['initialBytes']==[3,0,0,0,0,0,0,0]
    pair=[machine._derive_declared_region((root/side/'libexercise.so.1').read_bytes(),'exercise')
          for side in ('source','target')]
    result=relation.prove(*pair,selection['interface'],object_contract=entries[0])
    assert result['status']=='verified',result
    assert result['declaredInputDomainChecked'] and not result['allInputBitPatternsChecked']
    assert not result['programEquivalenceProved']


def test_actual_original_producer_acquires_cases_and_readback_pins_request(scalar_project):
    root,spec_path,spec,builds,inventory,_,_=scalar_project
    selection=d.read(inventory)['facts']['functions'][0]['functionSelection']
    request=root/'finite-api.json'
    project.write(request,{'schemaVersion':original.REQUEST,
        'projectEvaluationIdentity':spec['projectEvaluationIdentity'],
        'functionBindingIdentity':selection['functionBindingIdentity'],
        'domain':{'schemaVersion':api.SCHEMA,'claimScope':'bounded-api-under-declared-preconditions',
                  'cases':[{'arguments':[],'objects':[]}],'preconditions':[]},
        'assumptionSources':[d.snapshot(builds['source']['input']['path'])]})
    reference=proofs.acquire(spec_path,d.snapshot(inventory),root/'proofs.json',api_request=d.snapshot(request))
    value=proofs.check(reference['path'])
    row=value['functions'][0]
    assert row['entryDomainSource']=='declared-api-cases'
    assert row['proof']['allDeclaredCasesProved']
    assert row['proof']['scope'].startswith('declared-finite-api-cases')
    assert not row['proof']['allInputBitPatternsChecked'] and not value['programEquivalenceProved']
    request.write_text('{}')
    with pytest.raises(ValueError,match='DEPLOYMENT_INPUT_CHANGED'):proofs.check(reference['path'])


def test_foreign_api_request_does_not_grant_entry_domain(native_pair):
    _,request_path,_,_,spec=native_pair
    selection,_,_=selected();value=d.read(request_path)
    value['projectEvaluationIdentity']='foreign';project.write(request_path,value)
    with pytest.raises(ValueError,match='PROJECT_MISMATCH'):
        contracts.derive(d.snapshot(request_path),spec['projectEvaluationIdentity'],
                         {selection['functionBindingIdentity']:selection})
