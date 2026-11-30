"""Real linked relative tables and guarded entry-region counterexamples."""
import struct
import shutil
import subprocess

import pytest

from riscv2x86_py import program_machine_inventory as m
from riscv2x86_py import program_machine_image as mapped
from riscv2x86_py import program_machine_indirect as indirect
from riscv2x86_py import native_captured_deployment as d
from .test_program_machine_inventory import rv_elf
from .test_phase217_machine_prerequisites import native, var, op
from .test_phase220_function_subjects import homonyms


def table_image(tmp_path, *, mutable=False, interior=False, external=False, relocated=False, mixed=False):
    cc = shutil.which('gcc')
    if cc is None: pytest.skip('native GNU compiler/linker required')
    section = '.data' if mutable else '.rodata'
    access = ('mov (%rax,%rdi,8),%rax\n' if relocated else
              ('shl $20,%rdi\n' if mixed else '') + 'movslq (%rax,%rdi,4),%rdx\nadd %rdx,%rax\n')
    entries = '.quad first,second' if relocated else '.long first-table,'
    if not relocated: entries += 'other-table' if external else 'first+1-table' if interior else 'second-table'
    source = tmp_path / 'tables.S'; image = tmp_path / 'tables.so'
    source.write_text('.text\n.globl subject\n.type subject,@function\nsubject:\n'
        'and $1,%edi\nlea table(%rip),%rax\n' + access +
        'jmp *%rax\nfirst: mov $7,%eax\nret\nsecond: nop\nret\n.size subject,.-subject\n'
        '.hidden other\n.globl other\n.type other,@function\nother: ret\n.size other,.-other\n'
        '.section ' + section + '\n.p2align 3\ntable:\n' + entries +
        '\n.section .note.GNU-stack,"",@progbits\n')
    subprocess.run([cc, '-shared', '-fPIC', str(source), '-o', str(image)], check=True, capture_output=True)
    return image.read_bytes()


def resized(raw, symbol, size):
    result = bytearray(raw)
    elf = d.parse(raw, readonly=True)
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    for row in elf['staticSymbols'] + elf['dynamicSymbols']:
        if row['defined'] and row['type'] == 2 and row['name'] == symbol:
            table = struct.unpack_from('<Q', raw, shoff + row['tableIndex'] * 64 + 24)[0]
            struct.pack_into('<Q', result, table + row['entryIndex'] * 24 + 16, size)
    return bytes(result)


def loaded_rv(code, flags=5):
    raw = bytearray(rv_elf(code))
    offset = (len(raw) + 7) & ~7
    raw.extend(bytes(offset - len(raw)))
    raw.extend(struct.pack('<IIQQQQQQ', 1, flags, 64, 4096, 4096, len(code), len(code), 1))
    struct.pack_into('<Q', raw, 32, offset)
    struct.pack_into('<HH', raw, 54, 56, 1)
    return bytes(raw)


def test_relative_readonly_table_targets_reach_the_original_frame_checker(tmp_path):
    raw = table_image(tmp_path)
    f = m.derive(raw, 'subject'); c = f['machineControlPrerequisites']
    target, = c['indirectControlTargets']
    assert target['allTargetsInternalInstructionBoundaries']
    assert len(target['targetAddresses']) == 2
    assert len(target['imageReadEvidence']) == 2
    assert all(x['relocationOverlapChecked'] and not x['runtimeMemoryVerified'] for x in target['imageReadEvidence'])
    assert c['normalControlFlowClosed']
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert 'recorded-readonly-mappings-and-bytes-unchanged' in f['derivedCallContracts']['rootContract']['entryAssumptions']
    assert not f['machineAbiClosureVerified'] and not f['candidateInstructionExecutionCoverageVerified']


@pytest.mark.parametrize('options', [
    {'mutable': True}, {'interior': True}, {'external': True},
    {'relocated': True}, {'mixed': True},
])
def test_mutable_relocated_mixed_and_noninstruction_tables_cannot_grant_proof(tmp_path, options):
    f = m.derive(table_image(tmp_path, **options), 'subject')
    target, = f['machineControlPrerequisites']['indirectControlTargets']
    assert not target['allTargetsInternalInstructionBoundaries']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_changed_table_cannot_reuse_unchanged_instruction_bytes(tmp_path):
    raw = table_image(tmp_path); before = m.derive(raw, 'subject')
    evidence = before['machineControlPrerequisites']['indirectControlTargets'][0]['imageReadEvidence'][0]
    changed = bytearray(raw)
    struct.pack_into('<I', changed, evidence['mapping']['fileOffset'], 0)
    after = m.derive(bytes(changed), 'subject')
    assert before['codeDigest'] == after['codeDigest']
    assert before['functionSubject']['imageDigest'] != after['functionSubject']['imageDigest']
    assert not after['machineControlPrerequisites']['normalControlFlowClosed']


def test_unknown_call_does_not_restore_readonly_image_availability(tmp_path):
    raw = table_image(tmp_path); image = mapped.produce(raw)
    initial = {indirect._IMAGE_AVAILABLE: frozenset([1])}
    state = indirect._step(op('CALL', [var('ram', 0)]), initial, image)
    a = m.derive(raw, 'subject')['machineControlPrerequisites']['indirectControlTargets'][0]['imageReadEvidence'][0]['address']
    state = indirect._step(op('LOAD', [{'addressSpace': 'ram'}, var('const', a)], var('register', 0, 4)), state, image)
    assert ('register', 0, 4) not in state


def test_image_capability_and_json_do_not_authorize_mapping():
    with pytest.raises(ValueError, match='PRODUCER_REQUIRED'):
        mapped.MappedImage(b'')
    nodes = {(0, 0): op('BRANCHIND', [var('register', 0)])}
    with pytest.raises(ValueError, match='IMAGE_BYTES_REQUIRED'):
        indirect.resolve(nodes, {0: (0, 0)}, {(0, 0): []}, (0, 0), image_bytes={'readonly': True})


def test_table_read_budget_keeps_targets_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(mapped, 'MAX_READ_BYTES', 0)
    f = m.derive(table_image(tmp_path), 'subject')
    assert not f['machineControlPrerequisites']['normalControlFlowClosed']


def test_rv_truncated_symbol_gets_a_separate_closed_machine_region():
    raw = loaded_rv(bytes.fromhex('13051500e31e05fe7e858280'))
    raw = resized(raw, 'rv', 6)
    f = m.derive(raw, 'rv')
    assert f['byteSize'] == 6 and not f['linearByteDecodeComplete']
    assert f['gaps'][0]['reasonCode'] == 'MACHINE_DECLARED_RANGE_TRUNCATES_INSTRUCTION'
    assert not f['functionExtentVerified']
    region = f['machineRegionAnalysis']
    assert region['byteSize'] == 12 and region['linearByteDecodeComplete']
    assert region['machineRegionEvidence']['machineRange'] == [4096, 4108]
    assert f['machineControlPrerequisites']['normalControlFlowClosed']
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert f['analysisCodeDigest'] == region['codeDigest']
    assert not f['controlFlowGraphVerified'] and not f['machineAbiClosureVerified']


def test_no_mapped_executable_range_cannot_use_nearby_bytes():
    raw = resized(rv_elf(bytes.fromhex('13051500e31e05fe7e858280')), 'rv', 6)
    f = m.derive(raw, 'rv')
    assert 'machineRegionAnalysis' not in f
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_writable_executable_mapping_cannot_authorize_region_expansion():
    raw = resized(loaded_rv(bytes.fromhex('13051500e31e05fe7e858280'), flags=7), 'rv', 6)
    f = m.derive(raw, 'rv')
    assert 'machineRegionAnalysis' not in f
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_region_budget_cannot_turn_a_partial_prefix_into_a_frame(tmp_path, monkeypatch):
    raw = resized(loaded_rv(bytes.fromhex('13051500e31e05fe7e858280')), 'rv', 6)
    monkeypatch.setattr(m, 'MAX_REGION_ATTEMPTS', 0)
    f = m.derive(raw, 'rv')
    assert 'machineRegionAnalysis' not in f
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_all_paths_must_close_not_just_the_first_return(tmp_path):
    # native() creates a second function entry immediately after the complete
    # subject; resizing metadata must not make that entry part of this region.
    from .test_phase219_call_contracts import image
    raw = image(tmp_path, 'test %edi,%edi\nje 1f\nret\n1: mov $7,%eax\nret', 'ret').read_bytes()
    full = m._derive_region(raw, 'subject')
    first = next(r for r in full['instructions'] if any(o['opcode'] == 'RETURN' for o in r['structuredPcode']))
    cut = first['address'] + first['size'] - full['virtualAddress']
    f = m.derive(resized(raw, 'subject', cut), 'subject')
    assert f['machineRegionAnalysis']['byteSize'] > cut
    assert len(f['machineControlPrerequisites']['returnSites']) == 2
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_next_function_entry_is_a_guard_not_a_function_extent_proof(tmp_path):
    from .test_phase219_call_contracts import image
    raw = image(tmp_path, 'nop', 'ret').read_bytes()
    f = m.derive(raw, 'subject')
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert not f['functionExtentVerified']


def test_malformed_load_alignment_cannot_authorize_a_memory_mapping(tmp_path):
    raw = bytearray(table_image(tmp_path))
    phoff = struct.unpack_from('<Q', raw, 32)[0]
    phstride, count = struct.unpack_from('<HH', raw, 54)
    for n in range(count):
        if struct.unpack_from('<I', raw, phoff + n * phstride)[0] == 1:
            struct.pack_into('<Q', raw, phoff + n * phstride + 48, 3)
            break
    with pytest.raises(ValueError, match='ALIGNMENT_OR_RANGE'):
        mapped.produce(bytes(raw))


@pytest.mark.parametrize('same_virtual', [False, True])
def test_overlapping_or_writable_file_alias_mappings_reject_table_reads(tmp_path, same_virtual):
    original = table_image(tmp_path)
    f = m.derive(original, 'subject')
    evidence = f['machineControlPrerequisites']['indirectControlTargets'][0]['imageReadEvidence'][0]
    raw = bytearray(original)
    phoff = struct.unpack_from('<Q', raw, 32)[0]
    stride, count = struct.unpack_from('<HH', raw, 54)
    headers = raw[phoff:phoff + stride * count]
    offset = (len(raw) + 7) & ~7
    raw.extend(bytes(offset - len(raw)))
    raw.extend(headers)
    address = evidence['address'] if same_virtual else evidence['address'] + 0x100000
    raw.extend(struct.pack('<IIQQQQQQ', 1, 4 if same_virtual else 6,
        evidence['mapping']['fileOffset'], address, address, 4, 4, 1))
    struct.pack_into('<Q', raw, 32, offset)
    struct.pack_into('<HH', raw, 54, 56, count + 1)
    image = mapped.produce(bytes(raw))
    assert image.read(evidence['address'], 4) is None


@pytest.mark.parametrize('size', [1, 5, 7, 11])
def test_region_growth_uses_isa_alignment_not_the_bad_symbol_size_parity(size):
    raw = resized(loaded_rv(bytes.fromhex('13051500e31e05fe7e858280')), 'rv', size)
    f = m.derive(raw, 'rv')
    assert f['byteSize'] == size
    assert f['machineRegionAnalysis']['byteSize'] == 12
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert not f['functionExtentVerified']


def test_unaligned_rv_entry_cannot_produce_a_machine_region():
    raw = bytearray(resized(loaded_rv(bytes.fromhex('13051500e31e05fe7e858280')), 'rv', 6))
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    symoff = struct.unpack_from('<Q', raw, shoff + 2 * 64 + 24)[0]
    struct.pack_into('<Q', raw, symoff + 24 + 8, 4097)
    with pytest.raises(ValueError, match='INSTRUCTION_ALIGNMENT_REQUIRED'):
        m.derive(bytes(raw), 'rv')
