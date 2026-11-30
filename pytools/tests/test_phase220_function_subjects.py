"""Exact ELF subjects and finite indirect edges with adversarial joins."""
from copy import deepcopy
import shutil
import subprocess

import pytest

from riscv2x86_py import program_machine_inventory as inventory
from riscv2x86_py import program_machine_indirect as indirect
from riscv2x86_py import native_captured_deployment as d
from .test_phase217_machine_prerequisites import native, var, op
from .test_phase219_call_contracts import facts
from .test_program_machine_inventory import rv_elf


def homonyms(tmp_path):
    cc = shutil.which('gcc')
    if cc is None: pytest.skip('native GCC required')
    for name, body in [('one', 'ret'), ('two', 'nop\nret')]:
        (tmp_path / (name + '.S')).write_text('.text\n.type worker,@function\nworker:\n' + body +
            '\n.size worker,.-worker\n.globl ' + name + '\n.type ' + name + ',@function\n' + name +
            ':\nsub $8,%rsp\ncall worker\nadd $8,%rsp\nret\n.size ' + name + ',.-' + name +
            '\n.section .note.GNU-stack,"",@progbits\n')
    lib = tmp_path / 'homonyms.so'
    subprocess.run([cc, '-shared', '-fPIC', str(tmp_path / 'one.S'), str(tmp_path / 'two.S'), '-o', str(lib)],
                   check=True, capture_output=True)
    return lib.read_bytes()


def test_exact_direct_addresses_select_distinct_homonymous_local_functions(tmp_path):
    raw = homonyms(tmp_path)
    with pytest.raises(ValueError, match='UNIQUE_SIZED_SYMBOL_REQUIRED'):
        inventory.function_region(raw, 'worker')
    subjects = []
    for name, size in [('one', 1), ('two', 2)]:
        f = inventory.derive(raw, name); graph = f['derivedCallContracts']
        child, = [r for r in graph['functions'] if r['functionSymbol'] == 'worker']
        subjects.append(child['functionSubject'])
        assert child['byteSize'] == size
        assert graph['rootContract']['normalFrameTransferVerified']
        assert f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']
        assert child['contract']['functionSubject'] == child['functionSubject']
        assert inventory._derive_region(raw, subject=child['functionSubject'])['byteSize'] == size
    assert subjects[0] != subjects[1]


@pytest.mark.parametrize('field,value', [('imageDigest', 'sha256:wrong'), ('size', 99), ('name', 'worker'),
                                      ('entryIndex', -1), ('sectionIndex', 0), ('tableIndex', True)])
def test_subject_rejects_wrong_image_extent_symbol_and_boolean_index(tmp_path, field, value):
    raw = homonyms(tmp_path); f = inventory.derive(raw, 'one')
    subject = deepcopy(f['functionSubject'])
    if field == 'imageDigest': subject[field] = value
    else: subject['symbol'][field] = value
    with pytest.raises(ValueError, match='SUBJECT_'):
        inventory.function_region(raw, subject=subject)


def test_child_failure_and_access_requirements_retain_exact_subject_and_pcode(tmp_path):
    f = facts(tmp_path, 'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret', 'movq $1,(%rdi)\njmp *%rax')
    child, = [r for r in f['derivedCallContracts']['functions'] if r['functionSymbol'] == 'helper']
    diagnostics = child['regionDiagnostics']
    assert diagnostics['functionSubject'] == child['functionSubject']
    assert diagnostics['failedControlNodes'] and diagnostics['controlInstructionEvidence']
    access, = child['memoryAccessRequirements']
    assert access['access'] == 'write' and access['widthBytes'] == 8
    assert access['addressExpression']['kind'] == 'entry-register-value'
    assert not access['objectAccessProofProduced'] and not access['withinCurrentAllocatedFrame']
    assert not child['contract']['normalFrameTransferVerified']
    assert child['contract']['contractIdentity'] == d.identity({k: v for k, v in child['contract'].items() if k != 'contractIdentity'})


def test_decode_gap_keeps_only_the_recorded_region_bytes(tmp_path, monkeypatch):
    monkeypatch.setattr(inventory, 'MAX_OPS', 0)
    f = native(tmp_path, 'ret')
    assert not f['linearByteDecodeComplete']
    assert f['failureByteWindows'] == [{'address': f['virtualAddress'], 'bytes': 'c3'}]
    assert f['derivedCallContracts']['functions'][0]['regionDiagnostics']['gaps']


def test_real_decoded_computed_local_jump_uses_original_cfg_and_frame_consumer(tmp_path):
    f = native(tmp_path, 'and $1,%edi\nlea 1f(%rip),%rax\nadd %rdi,%rax\njmp *%rax\n1: nop\nret')
    cfg = f['machineControlPrerequisites']; target, = cfg['indirectControlTargets']
    assert target['allTargetsInternalInstructionBoundaries'] and len(target['targetAddresses']) == 2
    assert cfg['normalControlFlowClosed'] and cfg['stackPointerRelationChecked']
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert not cfg['machineAbiClosureVerified'] and not f['candidateInstructionExecutionCoverageVerified']
    assert not f['derivedCallContracts']['functions'][0]['dependencies']


@pytest.mark.parametrize('body', [
    'jmp *%rdi',
    '.hidden other\nlea other(%rip),%rax\njmp *%rax',
    'lea 1f+1(%rip),%rax\njmp *%rax\n1: mov $7,%eax\nret',
    'and $3,%edi\nlea 1f(%rip),%rax\nadd %rdi,%rax\njmp *%rax\n1: nop\nret',
    'lea 1f(%rip),%rax\nmov (%rdi),%rax\njmp *%rax\n1: ret',
    'lea 1f(%rip),%rax\nmovb %dil,%al\njmp *%rax\n1: ret',
])
def test_unknown_external_interior_mixed_and_memory_targets_remain_unproved(tmp_path, body):
    f = native(tmp_path, body); cfg = f['machineControlPrerequisites']
    assert not cfg['indirectControlTargets'][0]['allTargetsInternalInstructionBoundaries']
    assert not cfg['normalControlFlowClosed']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_new_backedge_cannot_preserve_an_earlier_constant_target():
    a = var('register', 0)
    nodes = {(0, 0): op('COPY', [var('const', 8)], a),
             (4, 0): op('BRANCHIND', [a]), (8, 0): op('COPY', [var('register', 8)], a)}
    starts = {pc: (pc, 0) for pc in (0, 4, 8)}
    edges = {(0, 0): [((4, 0), 'flow')], (4, 0): [], (8, 0): [((4, 0), 'flow')]}
    target, = indirect.resolve(nodes, starts, edges, (0, 0))
    assert not target['allTargetsInternalInstructionBoundaries']
    assert target['targetAddresses'] is None
    assert edges[4, 0]  # explored edges survive, but they grant no closed CFG


@pytest.mark.parametrize('budget', ['MAX_STEPS', 'MAX_ROUNDS', 'MAX_VALUES'])
def test_indirect_budgets_cannot_grant_partial_target_proofs(tmp_path, monkeypatch, budget):
    monkeypatch.setattr(indirect, budget, 0)
    f = native(tmp_path, 'lea 1f(%rip),%rax\njmp *%rax\n1: ret')
    assert not f['machineControlPrerequisites']['normalControlFlowClosed']


def test_union_of_all_conditional_paths_and_unknown_path_is_conservative(tmp_path):
    f = native(tmp_path, 'lea 1f(%rip),%rax\ntest %edi,%edi\nje 2f\nmov %rdi,%rax\n2: jmp *%rax\n1: ret')
    assert not f['machineControlPrerequisites']['normalControlFlowClosed']


def test_resolved_jump_does_not_hide_bad_saved_state_on_another_target(tmp_path):
    f = native(tmp_path, 'and $1,%edi\nlea 1f(%rip),%rax\nimul $2,%rdi,%rdi\nadd %rdi,%rax\njmp *%rax\n1: ret\nnop\nmov $7,%rbx\nret')
    cfg = f['machineControlPrerequisites']
    assert cfg['indirectControlTargets'][0]['allTargetsInternalInstructionBoundaries']
    assert cfg['normalControlFlowClosed'] and len(cfg['returnSites']) == 2
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_unknown_input_is_never_a_singular_observed_jump_index():
    out = var('register', 0)
    state = indirect._step(op('INT_AND', [var('register', 8), var('const', 5)], out), {})
    assert state['register', 0, 8] == frozenset([0, 1, 4, 5])


@pytest.mark.parametrize('offset,verified', [(12, True), (10, False), (16, False)])
def test_rv_actual_auipc_addi_jalr_target_bit_clear_is_not_an_unknown_mask(offset, verified):
    import struct
    # auipc t0,0; addi t0,t0,offset; jalr zero,t0,0; ret.
    # Exact RV64 bytes; not a cross-compiled or executed corpus image.
    code = struct.pack('<IIII', 0x297, (offset << 20) | 0x28293, 0x28067, 0x8067)
    f = inventory.derive(rv_elf(code), 'rv'); cfg = f['machineControlPrerequisites']
    target, = cfg['indirectControlTargets']
    assert target['allTargetsInternalInstructionBoundaries'] is verified
    assert target['targetAddresses'] == [4096 + offset]
    assert cfg['normalControlFlowClosed'] is verified
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified'] is verified
    assert not f['machineAbiClosureVerified']
