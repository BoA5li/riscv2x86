"""Control frames and caller data have separate, byte-bound proof contracts."""
import json
import struct
import pytest

from riscv2x86_py import program_machine_inventory as inventory
from riscv2x86_py import program_machine_call_contracts as frames
from riscv2x86_py import program_machine_image as mapped
from riscv2x86_py import native_captured_deployment as deployment
from .test_phase219_call_contracts import facts, rv_pair
from .test_phase222_mapped_regions import table_image
from .test_phase223_memory_premises import root_record
from .test_program_machine_inventory import machine_project
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured

CALLER = 'push %rbx\nsub $16,%rsp\ncall helper\nadd $16,%rsp\npop %rbx\nret'


@pytest.mark.parametrize('offset,expected', [(16, True), (24, False), (32, False)])
def test_callee_data_write_invalidates_only_overlapping_caller_cells(tmp_path, offset, expected):
    f = facts(tmp_path, CALLER, 'movq $1,%d(%%rsp)\nret' % offset)
    g = f['derivedCallContracts']
    helper = next(r for r in g['functions'] if r['functionSymbol'] == 'helper')
    assert helper['contract']['normalFrameTransferVerified']
    effects = helper['contract']['frameMemoryEffects']
    assert effects['entrySpWriteRanges'] == [[offset, offset + 8]]
    assert not effects['unknownWrite']
    assert not effects['callerNonnegativeEntrySpMemoryPreserved']
    assert g['rootContract']['normalFrameTransferVerified'] is expected
    assert not g['rootContract']['completeMachineAbiVerified']
    assert f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']


def test_modified_caller_data_cannot_keep_a_stale_stack_adjustment(tmp_path):
    caller = ('push %rbx\nsub $16,%rsp\nmovq $16,8(%rsp)\ncall helper\n'
              'mov 8(%rsp),%rax\nadd %rax,%rsp\npop %rbx\nret')
    f = facts(tmp_path, caller, 'movq $0,16(%rsp)\nret')
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert 'MACHINE_FRAME_RETURN_OR_SAVED_STATE_UNPROVEN' in f['derivedCallContracts']['rootContract']['reasonCodes']


@pytest.mark.parametrize('offset,expected', [(32, True), (48, False)])
def test_nested_effects_are_translated_at_every_call_edge(tmp_path, offset, expected):
    extras = ('.globl grandchild\n.hidden grandchild\n.type grandchild,@function\n'
              'grandchild:\nmovq $1,%d(%%rsp)\nret\n.size grandchild,.-grandchild\n' % offset)
    f = facts(tmp_path, CALLER, 'sub $8,%rsp\ncall grandchild\nadd $8,%rsp\nret', extras=extras)
    assert f['derivedCallContracts']['analyzedFunctionCount'] == 3
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified'] is expected


def test_unknown_rv_data_effects_do_not_preserve_saved_caller_ra():
    f = inventory.derive(rv_pair('2330b50067800000'), 'rv')
    child = next(r for r in f['derivedCallContracts']['functions'] if r['functionSymbol'] == 'helper')
    assert child['contract']['normalFrameTransferVerified']
    assert child['contract']['frameMemoryEffects']['unknownWrite']
    assert f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_conditional_separation_never_preserves_arbitrary_data_constants(tmp_path):
    body = ('push %rbx\nsub $16,%rsp\nmovq $16,8(%rsp)\nmovq $0,(%rdi)\n'
            'mov 8(%rsp),%rax\nadd %rax,%rsp\npop %rbx\nret')
    f = facts(tmp_path, body); conditional = root_record(f)['conditionalFrameContract']
    assert conditional is not None
    assert not conditional['normalFrameTransferUnderSeparationVerified']
    protected = [r for p in conditional['premises'] for r in p['protectedEntrySpRelativeRanges']]
    assert [-16, -8] not in protected
    assert [-8, 0] in protected and [0, 8] in protected
    assert all(p['callerDataMayChange'] for p in conditional['premises'])
    assert all('callerLiveStorageMustBePreserved' not in p for p in conditional['premises'])


@pytest.mark.parametrize('kind', ['unknown', 'missing', 'malformed'])
def test_absent_or_unbounded_effects_cannot_preserve_caller_memory(kind):
    memory = {(0, 8): ('return', 0, 8), (-8, 8): ('constant', 7, 8)}
    effects = None if kind == 'missing' else {
        'schemaVersion': 'riscv2x86.machine-frame-write-effects.v1',
        'unknownWrite': kind == 'unknown',
        'entrySpWriteRanges': [[True, 8]] if kind == 'malformed' else []}
    assert frames._call_memory(memory, ('sp', -16, 8), effects, 8) == {}


def test_effect_budget_exhaustion_drops_memory_facts_not_the_obligation(tmp_path, monkeypatch):
    monkeypatch.setattr(frames, 'MAX_WRITE_RANGES', 0)
    f = facts(tmp_path, CALLER, 'movq $1,16(%rsp)\nret')
    helper = next(r for r in f['derivedCallContracts']['functions'] if r['functionSymbol'] == 'helper')
    assert helper['contract']['normalFrameTransferVerified']
    assert helper['contract']['frameMemoryEffects']['unknownWrite']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_effect_identity_changes_when_only_callee_write_range_changes(tmp_path):
    one = tmp_path / 'one'; two = tmp_path / 'two'; one.mkdir(); two.mkdir()
    a = facts(one, CALLER, 'movq $1,16(%rsp)\nret')
    b = facts(two, CALLER, 'movq $1,24(%rsp)\nret')
    ea = next(r['contract']['frameMemoryEffects'] for r in a['derivedCallContracts']['functions'] if r['functionSymbol'] == 'helper')
    eb = next(r['contract']['frameMemoryEffects'] for r in b['derivedCallContracts']['functions'] if r['functionSymbol'] == 'helper')
    assert ea['effectIdentity'] != eb['effectIdentity']
    assert a['codeDigest'] == b['codeDigest']


def test_resealed_false_write_effects_fail_original_rederivation(machine_project):
    from .test_phase217_machine_prerequisites import analysis_manifest
    from riscv2x86_py import program_machine_prerequisites as analysis
    from riscv2x86_py.project_build_records import identity
    manifest = analysis_manifest(machine_project); output = manifest.parent / 'forged-write-effects.json'
    value = analysis.acquire(manifest, 'value', output)
    contract = value['functions'][0]['facts']['derivedCallContracts']['rootContract']
    effects = contract['frameMemoryEffects']
    effects['entrySpWriteRanges'] = [[0, 8]]
    effects['effectIdentity'] = identity({k: v for k, v in effects.items() if k != 'effectIdentity'})
    contract['contractIdentity'] = identity({k: v for k, v in contract.items() if k != 'contractIdentity'})
    output.write_text(json.dumps(deployment.seal(
        {k: v for k, v in value.items() if k != 'analysisIdentity'}, 'analysisIdentity')))
    with pytest.raises(ValueError, match='REDERIVATION_MISMATCH'):
        analysis.check(output)


def test_main_writable_mapping_is_not_a_second_file_alias(tmp_path):
    raw = table_image(tmp_path, mutable=True); image = mapped.produce(raw)
    s = next(s for i, s in enumerate(image.sections) if image.section_names[i] == '.data')
    assessment = image.assess_mapping(s[3], 4)
    assert 'MACHINE_TABLE_LOAD_WRITABLE' in assessment['reasonCodes']
    assert 'MACHINE_TABLE_WRITABLE_FILE_ALIAS' not in assessment['reasonCodes']
    assert assessment['writableFileAliasLoadIndices'] == []
    assert image.read(s[3], 4) is None


def test_distinct_writable_file_alias_still_rejects_readonly_bytes(tmp_path):
    raw = bytearray(table_image(tmp_path)); before = mapped.produce(bytes(raw))
    s = next(s for i, s in enumerate(before.sections) if before.section_names[i] == '.rodata')
    slot = next(i for i, p in before.segments if p[0] == 0x6474e552)
    phoff = struct.unpack_from('<Q', raw, 32)[0]; stride = struct.unpack_from('<H', raw, 54)[0]
    struct.pack_into('<IIQQQQQQ', raw, phoff + stride * slot,
                     1, 6, s[4], s[3] + 0x100000, s[3] + 0x100000, s[5], s[5], 1)
    image = mapped.produce(bytes(raw))
    assert image.read(s[3], 4) is None
    assessment = image.denied[s[3], 4]['mappingAssessment']
    assert assessment['writableFileAliasLoadIndices'] == [slot]
    assert 'MACHINE_TABLE_WRITABLE_FILE_ALIAS' in assessment['reasonCodes']
