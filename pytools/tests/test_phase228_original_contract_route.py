from copy import deepcopy
from pathlib import Path

import pytest

from riscv2x86_py import native_l1_function_proofs as proofs
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import program_checked_evidence as evidence
from .test_phase227_original_l1_proofs import scalar_project
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured


def contract_file(root, identity, binding):
    path = root / 'entry-contracts.json'
    project.write(path, {'schemaVersion': proofs.CONTRACT_SCHEMA,
                        'projectEvaluationIdentity': identity,
                        'functions': [{'functionBindingIdentity': binding, 'objectContract': {}}]})
    return path


def test_original_producer_binds_contracts_and_does_not_promote_assumptions(scalar_project):
    root, specfile, spec, builds, inventory, _, _ = scalar_project
    facts = d.read(inventory)['facts']['functions'][0]
    contract = contract_file(root, spec['projectEvaluationIdentity'], facts['functionSelection']['functionBindingIdentity'])
    ref = proofs.acquire(specfile, d.snapshot(inventory), root / 'proofs.json', entry_contracts=d.snapshot(contract))
    value = proofs.check(ref['path'])
    assert value['entryContracts'] == d.snapshot(contract)
    assert value['statusCounts'] == {'inconclusive': 1}
    assert value['functions'][0]['reasonCodes'] == ['L1_OBJECT_CONTRACT_WITHOUT_POINTER_PARAMETERS']
    assert not value['programEquivalenceProved']
    # Changing a declared entry domain invalidates the original receipt.
    contract.write_text('{}')
    with pytest.raises(ValueError, match='DEPLOYMENT_INPUT_CHANGED'):
        proofs.check(ref['path'])


def test_foreign_project_and_unbound_function_contracts_rejected(scalar_project):
    root, specfile, spec, _, inventory, _, _ = scalar_project
    facts = d.read(inventory)['facts']['functions'][0]
    binding = facts['functionSelection']['functionBindingIdentity']
    contract = contract_file(root, 'foreign-project', binding)
    with pytest.raises(ValueError, match='PROJECT_OR_SCHEMA_MISMATCH'):
        proofs.acquire(specfile, d.snapshot(inventory), root / 'foreign.json', entry_contracts=d.snapshot(contract))
    project.write(contract, {'schemaVersion': proofs.CONTRACT_SCHEMA,
        'projectEvaluationIdentity': spec['projectEvaluationIdentity'],
        'functions': [{'functionBindingIdentity': 'foreign-function', 'objectContract': {}}]})
    with pytest.raises(ValueError, match='BINDING_INVALID'):
        proofs.acquire(specfile, d.snapshot(inventory), root / 'foreign-function.json', entry_contracts=d.snapshot(contract))


def test_checked_evidence_passes_same_checked_inventory_without_a_second_traversal(scalar_project, monkeypatch):
    root, specfile, spec, builds, inventory, _, _ = scalar_project
    ref = proofs.acquire(specfile, d.snapshot(inventory), root / 'proofs.json')
    from riscv2x86_py import program_machine_inventory as machines
    original = machines.check; calls = []
    def counted(path):
        calls.append(path)
        return original(path)
    monkeypatch.setattr(machines, 'check', counted)
    references = evidence.references(specfile, builds, d.snapshot(inventory))
    # Supply the original mandatory execution receipt via the existing route.
    programs = {}
    from riscv2x86_py.translation_validation import ProgramArtifact
    from riscv2x86_py.program_l1_execution import acquire
    for side, build in builds.items():
        row = build['program']; programs[side] = ProgramArtifact(side, row['path'], 'executable', row['digest'])
    folder = root / 'observation'; folder.mkdir()
    project.observe(spec, programs['source'], programs['target'], folder)
    references['l1Execution'] = acquire(specfile, references['builds'], folder)
    references['l1FunctionProofs'] = ref
    result = evidence.inspect_details(spec['projectEvaluationIdentity'], references)
    assert result['functionRefinement']['allEditedFunctionsProved']
    assert len(calls) == 1
    # A separate public check still traverses the graph afresh.
    proofs.check(ref['path'])
    assert len(calls) == 2


def test_optional_entry_contract_is_forwarded_through_original_assessment(monkeypatch):
    from riscv2x86_py import native_api_assessment as assessment
    monkeypatch.setattr(assessment.campaign, 'check_preflight',
                        lambda path: {'selection': {'runtimeAcquisitionRecommended': False}})
    calls = []
    monkeypatch.setattr(assessment, 'acquire', lambda *args, **kwargs: calls.append((args, kwargs)) or 'checked')
    assert assessment.complete('preflight', 'output', l1_function_contracts='objects') == 'checked'
    assert calls[0][1]['l1_function_contracts'] == 'objects'
    assert assessment.request_arguments({'apiL2': {'path': 'l2'},
        'l1FunctionContracts': {'path': 'objects'}}) == {'api_l2_result': 'l2', 'l1_function_contracts': 'objects'}
