"""Actual decoded local-call proofs and adversarial bound/effect counterexamples."""
from copy import deepcopy
from pathlib import Path
import shutil
import subprocess

import pytest

from riscv2x86_py import program_machine_inventory as inventory
from riscv2x86_py import program_machine_call_contracts as contracts
from riscv2x86_py import program_machine_cfg as cfg
from .test_program_machine_inventory import machine_project
from .test_phase217_machine_prerequisites import analysis_manifest, var, op, row
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured


def image(tmp_path, caller, callee, *, plt=False, callee_name='helper', extras=''):
    cc = shutil.which('gcc')
    if cc is None: pytest.skip('native GCC required')
    src = tmp_path / 'frame.S'; lib = tmp_path / 'frame.so'
    src.write_text('.text\n.globl subject\n.type subject,@function\nsubject:\n' + caller +
        '\n.size subject,.-subject\n.p2align 4\n.globl ' + callee_name + '\n' +
        ('' if plt else '.hidden ' + callee_name + '\n') +
        '.type ' + callee_name + ',@function\n' + callee_name + ':\n' + callee +
        '\n.size ' + callee_name + ',.-' + callee_name + '\n' + extras + '\n.section .note.GNU-stack,"",@progbits\n')
    subprocess.run([cc, '-shared', '-fPIC', str(src), '-o', str(lib)], check=True, capture_output=True)
    return lib


def facts(tmp_path, caller, callee='ret', **kwargs):
    return inventory.derive(image(tmp_path, caller, callee, **kwargs).read_bytes(), 'subject')


@pytest.mark.parametrize('caller,callee', [
    ('sub $8,%rsp\ncall helper\nadd $8,%rsp\nret', 'ret'),
    ('push %rbp\nmov %rsp,%rbp\ncall helper\nleave\nret', 'push %rbp\nmov %rsp,%rbp\nleave\nret'),
    ('push %rbx\ncall helper\npop %rbx\nret', 'mov $7,%rax\nret'),
])
def test_exact_local_callee_lemma_is_consumed_and_stack_survives(tmp_path, caller, callee):
    f = facts(tmp_path, caller, callee); graph = f['derivedCallContracts']; c = f['machineControlPrerequisites']
    assert graph['rootContract']['normalFrameTransferVerified']
    assert c['normalControlFlowClosed'] and c['stackPointerRelationChecked']
    call, = c['callSites']
    assert call['calleeNormalFrameTransferVerified'] and call['frameContractIdentity']
    assert call['stackAlignmentStatus'] == 'satisfied'
    assert c['returnSites'][0]['returnAddressIdentityVerified']
    assert not call['calleeEffectsVerified'] and not c['machineAbiClosureVerified']


@pytest.mark.parametrize('callee', [
    'mov $1,%rbx\nret', 'movq $0,(%rsp)\nret',
    'push %rbp\nmovb $0,1(%rsp)\npop %rbp\nret',
    'sub $8,%rsp\nret', 'movq $1,(%rdi)\nret',
])
def test_bad_saved_state_return_word_and_unseparated_writes_cannot_grant_contract(tmp_path, callee):
    f = facts(tmp_path, 'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret', callee)
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert not f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']
    assert not f['machineControlPrerequisites']['normalControlFlowClosed']


def test_candidate_plt_contract_is_not_a_bound_contract(tmp_path):
    f = facts(tmp_path, 'sub $8,%rsp\ncall helper@PLT\nadd $8,%rsp\nret', plt=True)
    graph = f['derivedCallContracts']
    callee = next(r for r in graph['functions'] if r['functionSymbol'] == 'helper')
    assert callee['contract']['normalFrameTransferVerified']
    assert not graph['rootContract']['normalFrameTransferVerified']
    assert 'MACHINE_CALL_DYNAMIC_BINDING_REQUIRED' in graph['rootContract']['reasonCodes']
    assert not f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']


def test_noreturn_comes_from_control_proof_and_not_the_symbol_name(tmp_path):
    f = facts(tmp_path, 'sub $8,%rsp\ncall helper', '1: jmp 1b')
    assert f['derivedCallContracts']['rootContract']['noNormalReturnVerified']
    assert f['machineControlPrerequisites']['terminalCallSites'][0]['noReturnVerified']
    assert f['machineControlPrerequisites']['normalControlFlowClosed']
    assert not f['machineControlPrerequisites']['machineAbiClosureVerified']
    other = tmp_path / 'name'; other.mkdir()
    f = facts(other, 'sub $8,%rsp\ncall abort', 'ret', callee_name='abort')
    assert not f['derivedCallContracts']['rootContract']['noNormalReturnVerified']
    assert not f['machineControlPrerequisites']['terminalCallSites'][0]['noReturnVerified']


@pytest.mark.parametrize('caller,expected', [('jmp helper', True), ('sub $16,%rsp\njmp helper', False)])
def test_tail_normal_frame_requires_return_word_saved_state_and_entry_sp(tmp_path, caller, expected):
    f = facts(tmp_path, caller)
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified'] is expected
    tail, = f['machineControlPrerequisites']['tailTransferCandidates']
    assert tail['normalTailExitVerified'] is expected
    assert not tail['tailCallVerified']  # full argument/effect ABI is a separate obligation


def test_wrong_call_alignment_cannot_consume_a_correct_callee(tmp_path):
    f = facts(tmp_path, 'call helper\nret')
    call, = f['machineControlPrerequisites']['callSites']
    assert call['stackAlignmentStatus'] == 'violated'
    assert not call['calleeNormalFrameTransferVerified']


def test_alignment_alone_cannot_authorize_call_overlapping_entry_return_storage(tmp_path):
    f = facts(tmp_path, 'add $8,%rsp\ncall helper\nsub $8,%rsp\nret')
    call, = f['machineControlPrerequisites']['callSites']
    assert call['stackAlignmentStatus'] == 'satisfied'
    assert not call['calleeNormalFrameTransferVerified']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_large_frame_is_an_explicit_proof_budget_not_modular_stack_alias_assumption(tmp_path):
    f = facts(tmp_path, 'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret',
              'sub $2097152,%rsp\nadd $2097152,%rsp\nret')
    graph = f['derivedCallContracts']
    helper = next(r['contract'] for r in graph['functions'] if r['functionSymbol'] == 'helper')
    assert 'MACHINE_FRAME_RANGE_BUDGET_EXCEEDED' in helper['reasonCodes']
    assert not f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']


def test_unapplied_text_relocation_cannot_produce_byte_bound_frame_contract(tmp_path):
    f = facts(tmp_path, 'movabs $helper,%rax\nret')
    assert f['relocations']
    assert 'MACHINE_FRAME_CODE_RELOCATION_EFFECT_REQUIRED' in f['derivedCallContracts']['rootContract']['reasonCodes']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_existing_affine_sp_proof_is_not_overwritten_by_a_less_precise_frame_lemma(tmp_path):
    lib = image(tmp_path, 'imul $1,%rsp,%rsp\nret', 'ret')
    baseline = inventory._derive_region(lib.read_bytes(), 'subject')
    combined = inventory.derive(lib.read_bytes(), 'subject')
    assert baseline['machineControlPrerequisites']['stackPointerRelationChecked']
    assert combined['machineControlPrerequisites']['stackPointerRelationChecked']
    assert combined['machineControlPrerequisites']['returnSites'][0]['postInstructionSpOffset'] == 8
    # The new lemma remains independently inconclusive rather than borrowing
    # an SP-only fact as saved-state or return-address proof.
    assert not combined['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_three_level_local_call_graph_consumes_independently_derived_children(tmp_path):
    f = facts(tmp_path, 'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret',
              'push %rbx\ncall grandchild\npop %rbx\nret',
              extras='.globl grandchild\n.hidden grandchild\n.type grandchild,@function\ngrandchild:\n'
                     'mov $7,%rax\nret\n.size grandchild,.-grandchild\n')
    assert f['derivedCallContracts']['analyzedFunctionCount'] == 3
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert f['machineControlPrerequisites']['normalControlFlowClosed']


def test_dead_decoded_call_does_not_require_an_unreachable_callee_contract(tmp_path):
    f = facts(tmp_path, 'ret\ncall helper@PLT', plt=True)
    assert f['derivedCallContracts']['analyzedFunctionCount'] == 1
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert f['machineControlPrerequisites']['normalControlFlowClosed']


def test_recursive_dependencies_do_not_assume_themselves_proved(tmp_path):
    f = facts(tmp_path, 'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret',
              'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret')
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert not f['machineControlPrerequisites']['normalControlFlowClosed']


def test_budgets_do_not_disappear_into_a_positive_frame(tmp_path, monkeypatch):
    lib = image(tmp_path, 'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret', 'ret')
    for name in ('MAX_FUNCTIONS', 'MAX_DEPTH', 'MAX_TOTAL_BYTES', 'MAX_STEPS'):
        with monkeypatch.context() as patch:
            patch.setattr(contracts, name, 0)
            f = inventory.derive(lib.read_bytes(), 'subject')
            assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
            assert not f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']


def test_fake_contract_markers_cannot_enter_cfg():
    with pytest.raises(ValueError, match='PRODUCER_REQUIRED'):
        contracts.DerivedContracts({}, {}, {})
    with pytest.raises(ValueError, match='PRODUCER_REQUIRED'):
        cfg.analyze([row([op('RETURN', [var('register', 8)])])], 4096, 4100, 243,
                    decode_complete=True, _contracts={'noNormalReturnVerified': True})


def test_changed_callee_body_cannot_reuse_unchanged_caller_code(tmp_path):
    lib = image(tmp_path, 'sub $8,%rsp\ncall helper\nadd $8,%rsp\nret', 'ret\nnop\nnop')
    before = inventory.derive(lib.read_bytes(), 'subject')
    assert before['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    # Preserve the caller's exact instruction bytes, change the callee's RET to INT3.
    import struct
    raw = bytearray(lib.read_bytes())
    elf, addr, code = inventory.function_region(bytes(raw), 'helper')
    shoff = struct.unpack_from('<Q', raw, 40)[0]; count = struct.unpack_from('<H', raw, 60)[0]
    for i in range(count):
        _, kind, flags, base, offset, size, *_ = struct.unpack_from('<IIQQQQIIQQ', raw, shoff + 64 * i)
        if kind == 1 and flags & 4 and base <= addr < base + size: raw[offset + addr - base] = 0xcc
    after = inventory.derive(bytes(raw), 'subject')
    assert after['codeDigest'] == before['codeDigest']
    assert not after['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_rehashed_invented_contract_is_rejected_by_original_receipt_checker(machine_project):
    import json
    from riscv2x86_py import program_machine_prerequisites as analysis
    from riscv2x86_py import native_captured_deployment as d
    manifest = analysis_manifest(machine_project); output = manifest.parent / 'call-analysis.json'
    value = analysis.acquire(manifest, 'value', output)
    value['functions'][0]['facts']['derivedCallContracts']['rootContract']['noNormalReturnVerified'] = True
    output.write_text(json.dumps(d.seal({k: v for k, v in value.items() if k != 'analysisIdentity'}, 'analysisIdentity')))
    with pytest.raises(ValueError, match='REDERIVATION_MISMATCH'): analysis.check(output)


def rv_pair(callee):
    """Exact RV64 encodings; no claim of cross-compiler or QEMU execution."""
    import struct
    caller = bytes.fromhex('130101ff23341100ef000001833081001301010167800000')
    code = caller + bytes.fromhex(callee)
    names = b'\0.text\0.symtab\0.strtab\0.shstrtab\0'; strings = b'\0rv\0helper\0'
    payload = bytearray(64); textoff = len(payload); payload.extend(code)
    while len(payload) % 8: payload.append(0)
    symoff = len(payload)
    payload.extend(bytes(24) + struct.pack('<IBBHQQ', 1, 0x12, 0, 1, 4096, len(caller)) +
                   struct.pack('<IBBHQQ', 4, 0x02, 0, 1, 4096 + len(caller), len(code) - len(caller)))
    stroff = len(payload); payload.extend(strings); nameoff = len(payload); payload.extend(names)
    while len(payload) % 8: payload.append(0)
    shoff = len(payload)
    sections = [(0,) * 10,
                (1, 1, 6, 4096, textoff, len(code), 0, 0, 2, 0),
                (7, 2, 0, 0, symoff, 72, 3, 2, 8, 24),
                (15, 3, 0, 0, stroff, len(strings), 0, 0, 1, 0),
                (23, 3, 0, 0, nameoff, len(names), 0, 0, 1, 0)]
    for section in sections: payload.extend(struct.pack('<IIQQQQIIQQ', *section))
    payload[:64] = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + bytes(9),
                              3, 243, 1, 0, 0, shoff, 5, 64, 0, 0, 64, 5, 4)
    return bytes(payload)


@pytest.mark.parametrize('callee', ['1305150067800000', '130101ff23348100033481001301010167800000'])
def test_actual_rv64_call_restores_ra_and_sp_through_stack_cells(callee):
    f = inventory.derive(rv_pair(callee), 'rv')
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']
    assert f['machineControlPrerequisites']['returnSites'][0]['returnAddressIdentityVerified']
    assert not f['machineAbiClosureVerified']


@pytest.mark.parametrize('callee', ['9300000067800000', '1304100067800000'])
def test_rv64_corrupt_ra_or_saved_gpr_cannot_supply_contract(callee):
    f = inventory.derive(rv_pair(callee), 'rv')
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert not f['machineControlPrerequisites']['callSites'][0]['calleeNormalFrameTransferVerified']
