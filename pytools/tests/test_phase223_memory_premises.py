"""Conditional premises remain distinct from original executable authority."""
import json
import struct

import pytest

from riscv2x86_py import program_machine_inventory as inventory
from riscv2x86_py import program_machine_image as mapped
from riscv2x86_py import native_captured_deployment as deployment
from .test_phase219_call_contracts import facts
from .test_phase222_mapped_regions import table_image
from .test_program_machine_inventory import machine_project
from .test_program_machine_inventory import rv_elf
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured


def root_record(f):
    return next(r for r in f['derivedCallContracts']['functions']
                if r['functionSubject'] == f['functionSubject'])


def test_pointer_write_can_have_a_conditional_frame_but_cannot_grant_a_call(tmp_path):
    f = facts(tmp_path, 'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret',
              'movq $1,(%rdi)\nret')
    child = next(r for r in f['derivedCallContracts']['functions'] if r['functionSymbol'] == 'helper')
    conditional = child['conditionalFrameContract']
    assert conditional['normalFrameTransferUnderSeparationVerified']
    assert conditional['premises'] and not conditional['premisesVerified']
    assert conditional['premises'][0]['protectedEntrySpRelativeRanges'] == [[0, 8]]
    assert not conditional['ordinaryCallConsumptionGranted']
    assert not child['contract']['normalFrameTransferVerified']
    assert not f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


@pytest.mark.parametrize('body', [
    'movq $1,(%rdi)\nmov $0,%rbx\nret',
    'movq $1,(%rdi)\nsub $8,%rsp\nret',
    'movq $1,(%rdi)\nmovq $0,(%rsp)\nret',
])
def test_separation_does_not_hide_register_stack_or_explicit_return_word_damage(tmp_path, body):
    f = facts(tmp_path, body)
    c = root_record(f)['conditionalFrameContract']
    assert c is not None and not c['normalFrameTransferUnderSeparationVerified']
    assert 'MACHINE_FRAME_RETURN_OR_SAVED_STATE_UNPROVEN' in c['remainingReasonCodes']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_saved_register_memory_is_an_explicit_conditional_premise(tmp_path):
    f = facts(tmp_path, 'push %rbx\nmov $9,%rbx\nmovq $1,(%rdi)\npop %rbx\nret')
    c = root_record(f)['conditionalFrameContract']
    assert c['normalFrameTransferUnderSeparationVerified']
    assert c['premises'][0]['protectedEntrySpRelativeRanges'] == [[-8, 0], [0, 8]]
    assert not c['premisesVerified'] and not c['completeMachineAbiVerified']


def test_affine_entry_address_retains_origin_without_inventing_pointer_bounds(tmp_path):
    f = facts(tmp_path, 'lea 24(%rdi),%rax\nmovq $1,(%rax)\nret')
    r = root_record(f)
    write, = [x for x in r['memoryAccessRequirements'] if x['access'] == 'write']
    assert write['addressExpression']['kind'] == 'entry-register-plus-constant-modulo-64'
    assert write['addressExpression']['offsetBytes'] == 24
    assert not write['addressExpression']['pointerRoleVerified']
    assert not write['addressExpression']['objectBoundsVerified']
    assert write['instructionEvidence']['operation']['opcode'] == 'STORE'
    assert not r['contract']['normalFrameTransferVerified']


@pytest.mark.parametrize('body,verified', [
    ('add $17,%rbx\nsub $17,%rbx\nret', True),
    ('sub $8,%rbx\nadd $8,%rbx\nret', True),
    ('add $17,%rbx\nsub $16,%rbx\nret', False),
    ('add $17,%ebx\nsub $17,%ebx\nret', False),
])
def test_modular_entry_arithmetic_proves_only_exact_full_register_restoration(tmp_path, body, verified):
    f = facts(tmp_path, body)
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified'] is verified


def test_changed_write_code_changes_the_conditional_premise_identity(tmp_path):
    one = tmp_path / 'one'; two = tmp_path / 'two'; one.mkdir(); two.mkdir()
    before = root_record(facts(one, 'movq $1,(%rdi)\nret'))['conditionalFrameContract']
    after = root_record(facts(two, 'movq $1,8(%rdi)\nret'))['conditionalFrameContract']
    assert before['conditionalContractIdentity'] != after['conditionalContractIdentity']
    assert before['premises'][0]['premiseIdentity'] != after['premises'][0]['premiseIdentity']


def test_mutable_table_reports_actual_permission_and_offset_facts_without_reading(tmp_path):
    raw = table_image(tmp_path, mutable=True)
    f = inventory.derive(raw, 'subject')
    target, = f['machineControlPrerequisites']['indirectControlTargets']
    assert not target['allTargetsInternalInstructionBoundaries']
    rejected = target['imageReadRejections'][0]['mappingAssessment']
    assert 'MACHINE_TABLE_SECTION_WRITABLE' in rejected['reasonCodes']
    assert 'MACHINE_TABLE_LOAD_WRITABLE' in rejected['reasonCodes']
    assert rejected['sections'][0]['name'] == '.data'
    assert rejected['loads'][0]['coversFileBackedAccess']
    assert not rejected['runtimeProtectionVerified'] and not target['imageReadEvidence']


def test_relro_marker_is_reported_but_does_not_authorize_a_mutable_table(tmp_path):
    raw = bytearray(table_image(tmp_path, mutable=True)); original = mapped.produce(bytes(raw))
    section = next(s for i, s in enumerate(original.sections) if original.section_names[i] == '.data')
    phoff = struct.unpack_from('<Q', raw, 32)[0]; stride = struct.unpack_from('<H', raw, 54)[0]
    slot = next(i for i, s in original.segments if s[0] == 0x6474e552)
    struct.pack_into('<IIQQQQQQ', raw, phoff + slot * stride,
                     0x6474e552, 4, section[4], section[3], section[3], section[5], section[5], 1)
    image = mapped.produce(bytes(raw))
    assert image.read(section[3], 4) is None
    assessment = image.denied[section[3], 4]['mappingAssessment']
    assert assessment['relroRanges'][0]['coversAccess']
    assert not assessment['runtimeProtectionVerified']


def test_resealed_conditional_json_cannot_be_consumed_by_original_checker(machine_project):
    from .test_phase217_machine_prerequisites import analysis_manifest
    from riscv2x86_py import program_machine_prerequisites as analysis
    manifest = analysis_manifest(machine_project); output = manifest.parent / 'forged-conditional.json'
    value = analysis.acquire(manifest, 'value', output)
    value['functions'][0]['facts']['derivedCallContracts']['functions'][0]['conditionalFrameContract'] = {
        'premisesVerified': True, 'ordinaryCallConsumptionGranted': True}
    output.write_text(json.dumps(deployment.seal(
        {k: v for k, v in value.items() if k != 'analysisIdentity'}, 'analysisIdentity')))
    with pytest.raises(ValueError, match='REDERIVATION_MISMATCH'):
        analysis.check(output)


def test_compact_diagnostics_preserve_conditional_not_unconditional_authority(tmp_path):
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[2] / 'experiment/verify_program_machine.py'
    spec = importlib.util.spec_from_file_location('phase223_verify_machine', path)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    f = facts(tmp_path, 'movq $1,(%rdi)\nret')
    output = module.diagnostics({'analysisIdentity': 'test-bound-analysis',
                                 'functions': [{'side': 'target', 'facts': f}]})
    side, = output['functions']
    assert side['ordinaryNormalFrameFunctionCount'] == 0
    assert side['conditionalNormalFrameFunctionCount'] == 1
    assert not side['rootNormalFrameTransferVerified']
    assert not output['programProofProduced'] and not output['semanticApproval']
    item, = side['functionsWithOpenObligations']
    assert item['nonFrameWrites'][0]['instructionEvidence']
    assert not item['conditionalFrameContract']['premisesVerified']


def test_rv_register_return_does_not_imply_caller_data_preservation():
    # sd a1,0(a0); ret. Normal GPR return is proved, but unknown writes
    # MUST invalidate caller memory when this summary is consumed.
    f = inventory.derive(rv_elf(bytes.fromhex('2330b50067800000')), 'rv')
    record = root_record(f)
    assert record['contract']['normalFrameTransferVerified']
    effects = record['contract']['frameMemoryEffects']
    assert effects['unknownWrite'] and not effects['boundedWriteFootprintVerified']
    assert not record['contract']['callerDataPreservationImpliedByFrame']
    assert record['conditionalFrameContract'] is None
    assert not record['contract']['completeMachineAbiVerified']


def test_non_ram_store_cannot_be_erased_by_conditional_separation(tmp_path):
    from riscv2x86_py import program_machine_call_contracts as contracts
    from copy import deepcopy
    original = inventory._derive_region(image_for_invalid_store(tmp_path), 'subject')
    changed = deepcopy(original)
    for instruction in changed['instructions']:
        for operation in instruction['structuredPcode']:
            if operation['opcode'] == 'STORE':
                operation['inputs'][0]['addressSpace'] = 'register'
    summary, context = contracts._lemma(changed, {}, _assume_write_separation=True)
    assert not summary['normalFrameTransferVerified']
    assert 'MACHINE_FRAME_NONLOCAL_WRITE_SEPARATION_REQUIRED' in summary['reasonCodes']


def image_for_invalid_store(tmp_path):
    from .test_phase219_call_contracts import image
    return image(tmp_path, 'movq $1,(%rdi)\nret', 'ret').read_bytes()
