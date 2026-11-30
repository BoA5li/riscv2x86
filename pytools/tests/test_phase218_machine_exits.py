"""Static transfer identity is not callee selection, effects or tail ABI proof."""
from copy import deepcopy
import struct

import pypcode
import pytest

from riscv2x86_py import program_machine_inventory as inventory
from riscv2x86_py import program_machine_transfers as transfers
from riscv2x86_py import native_captured_deployment as d
from .test_phase217_machine_prerequisites import native
from .test_program_machine_inventory import binary, rv_elf
from .test_program_machine_inventory import machine_project
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured


def test_real_plt_tail_is_not_a_corrupt_boundary_or_a_verified_tail_call(tmp_path):
    facts = native(tmp_path, 'jmp other@PLT')
    assert not facts['declaredFunctionBoundaryContradicted']
    target, = facts['externalTransferIdentities']
    assert target['disposition'] == 'dynamic-jump-slot-trampoline'
    assert target['symbol']['name'] == 'other'
    assert target['symbol']['entryIndex'] == target['relocation']['symbolIndex']
    assert target['staticTargetIdentityChecked'] and not target['runtimeBindingVerified']
    cfg = facts['machineControlPrerequisites']
    tail, = cfg['tailTransferCandidates']
    assert tail['entrySpOffset'] == 0 and not tail['tailCallVerified']
    assert not cfg['normalControlFlowClosed'] and not cfg['stackPointerRelationChecked']
    assert 'MACHINE_FRAME_TAIL_EXIT_CONTRACT_REQUIRED' in cfg['stackReasonCodes']
    assert 'MACHINE_FRAME_NORMAL_RETURN_UNAVAILABLE' not in cfg['stackReasonCodes']


@pytest.mark.parametrize('body,delta', [('jmp other@PLT', 0), ('sub $16,%rsp\njmp other@PLT', -16)])
def test_balanced_and_unbalanced_tail_candidates_never_gain_abi(tmp_path, body, delta):
    facts = native(tmp_path, body)['machineControlPrerequisites']
    assert facts['tailTransferCandidates'][0]['entrySpOffset'] == delta
    assert not facts['machineAbiClosureVerified'] and not facts['stackPointerRelationChecked']


def test_terminal_call_preserves_unknown_return_behavior_instead_of_assuming_noreturn(tmp_path):
    facts = native(tmp_path, 'call other@PLT')['machineControlPrerequisites']
    terminal, = facts['terminalCallSites']
    assert terminal['returnBehavior'] == 'unknown' and not terminal['noReturnVerified']
    assert 'MACHINE_CFG_TERMINAL_CALL_RETURN_CONTRACT_REQUIRED' in facts['reasonCodes']
    assert 'MACHINE_CFG_REGION_FALLTHROUGH' not in facts['reasonCodes']
    assert not facts['normalControlFlowClosed']


def test_unknown_alignment_is_not_a_proved_violation(tmp_path):
    cfg = native(tmp_path, 'sub $8,%rsp\ncall other@PLT\ncall other@PLT\nadd $8,%rsp\nret')['machineControlPrerequisites']
    assert cfg['callSites'][0]['stackAlignmentStatus'] == 'satisfied'
    assert cfg['callSites'][0]['stackAlignmentSatisfied'] is True
    assert cfg['callSites'][1]['stackAlignmentStatus'] == 'unknown'
    assert cfg['callSites'][1]['stackAlignmentSatisfied'] is None


def test_known_misalignment_is_a_violation(tmp_path):
    call, = native(tmp_path, 'call other@PLT\nret')['machineControlPrerequisites']['callSites']
    assert call['stackAlignmentStatus'] == 'violated'
    assert call['stackAlignmentSatisfied'] is False


def test_same_symbol_name_cannot_supply_effect_or_runtime_contract(tmp_path):
    # The callee returns despite the familiar assertion-helper spelling.
    raw = native(tmp_path, 'jmp other@PLT')
    target = raw['externalTransferIdentities'][0]
    assert target['symbol']['defined']
    assert not target['calleeEffectsVerified'] and not target['runtimeBindingVerified']


def test_changed_jump_slot_and_duplicate_relocation_cannot_reuse_identity(binary):
    raw = binary.read_bytes(); elf = d.parse(raw)
    result = inventory.derive(raw, 'sample')
    entry, = result['externalTransferIdentities']
    address = entry['entryAddress']
    ctx = pypcode.Context(inventory.LANGUAGES[62])
    for change in ('wrong-type', 'duplicate', 'wrong-index', 'wrong-addend'):
        bad = deepcopy(elf)
        index = next(i for i, r in enumerate(bad['relocations']) if r == entry['relocation'])
        if change == 'wrong-type': bad['relocations'][index]['type'] = 8
        elif change == 'duplicate': bad['relocations'].append(deepcopy(bad['relocations'][index]))
        elif change == 'wrong-index': bad['relocations'][index]['symbolIndex'] = 999999
        else: bad['relocations'][index]['addend'] = 1
        assert not transfers.resolve(raw, bad, address, ctx)['staticTargetIdentityChecked']


def test_changed_stub_bytes_cannot_be_recognized_by_plt_name(binary):
    raw = binary.read_bytes(); elf = d.parse(raw)
    address = inventory.derive(raw, 'sample')['externalTransferIdentities'][0]['entryAddress']
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    count = struct.unpack_from('<H', raw, 60)[0]
    damaged = bytearray(raw)
    for index in range(count):
        _, kind, flags, base, off, size, *_ = struct.unpack_from('<IIQQQQIIQQ', raw, shoff + 64 * index)
        if kind == 1 and flags & 4 and base <= address < base + size:
            damaged[off + address - base] = 0xc3  # actual RET replaces indirect transfer
    ctx = pypcode.Context(inventory.LANGUAGES[62])
    assert not transfers.resolve(bytes(damaged), d.parse(bytes(damaged)), address, ctx)['staticTargetIdentityChecked']


def rv_trampoline_image():
    """A real RV64 AUIPC/LD/JALR stub and exact dynamic relocation fixture.

    No RV compiler, loader, or runtime execution is claimed by this fixture.
    """
    # Main function at 0x1000; stub at 0x2000; GOT slot at 0x3000.
    code = bytes.fromhex('6f100000')
    stub = bytes.fromhex('171e0000033e0e0067030e0013000000')
    names = b'\0.text\0.plt\0.got\0.dynsym\0.dynstr\0.rela.plt\0.symtab\0.strtab\0.shstrtab\0'
    dynstr = b'\0external\0'; strtab = b'\0rv\0'
    dynsym = bytes(24) + struct.pack('<IBBHQQ', 1, 0x12, 0, 0, 0, 0)
    symtab = bytes(24) + struct.pack('<IBBHQQ', 1, 0x12, 0, 1, 0x1000, 4)
    payload = bytearray(64); sections = [(0,) * 10]
    def section(name, kind, flags, address, content, link=0, info=0, stride=0):
        while len(payload) % 8: payload.append(0)
        offset = len(payload); payload.extend(content)
        sections.append((names.index(name.encode() + b'\0'), kind, flags, address,
                         offset, len(content), link, info, 8, stride))
    section('.text', 1, 6, 0x1000, code)
    section('.plt', 1, 6, 0x2000, stub)
    section('.got', 1, 3, 0x3000, bytes(8))
    section('.dynsym', 11, 2, 0, dynsym, 5, 1, 24)
    section('.dynstr', 3, 2, 0, dynstr)
    section('.rela.plt', 4, 2, 0, struct.pack('<QQq', 0x3000, (1 << 32) | 5, 0), 4, 3, 24)
    section('.symtab', 2, 0, 0, symtab, 8, 1, 24)
    section('.strtab', 3, 0, 0, strtab)
    section('.shstrtab', 3, 0, 0, names)
    while len(payload) % 8: payload.append(0)
    shoff = len(payload)
    for s in sections: payload.extend(struct.pack('<IIQQQQIIQQ', *s))
    payload[:64] = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + bytes(9),
                              3, 243, 1, 0, 0, shoff, 5, 64, 0, 0, 64, len(sections), 9)
    return bytes(payload)


def test_real_rv_stub_semantics_join_slot_and_keep_jalr_mask():
    facts = inventory.derive(rv_trampoline_image(), 'rv')
    target, = facts['externalTransferIdentities']
    assert target['disposition'] == 'dynamic-jump-slot-trampoline'
    assert target['slotAddress'] == 0x3000 and target['symbol']['name'] == 'external'
    assert target['targetAddressMask'] == (1 << 64) - 2
    assert not facts['declaredFunctionBoundaryContradicted']
    assert not facts['machineControlPrerequisites']['machineAbiClosureVerified']


def test_unknown_unconditional_exit_is_not_interior_boundary_conflict():
    result = inventory.derive(rv_elf(bytes.fromhex('6f100000')), 'rv')
    assert not result['declaredFunctionBoundaryContradicted']
    assert result['externalTransferIdentities'][0]['disposition'] == 'external-target-unresolved'
    assert not result['machineControlPrerequisites']['normalControlFlowClosed']


def test_noreturn_declaration_is_id_bound_and_does_not_approve_machine_exit(tmp_path):
    from riscv2x86_py.program_machine_call_declarations import observations, attach
    declaration = {'kind': 'FunctionDecl', 'id': 'callee', 'mangledName': 'other',
                   'inner': [{'kind': 'NoReturnAttr'}]}
    ref = {'kind': 'DeclRefExpr', 'referencedDecl': {'kind': 'FunctionDecl', 'id': 'callee'}}
    owner = {'kind': 'FunctionDecl', 'id': 'owner', 'mangledName': 'subject',
             'inner': [{'kind': 'CallExpr', 'inner': [ref]}]}
    ast = {'kind': 'TranslationUnitDecl', 'inner': [declaration, owner]}
    facts = attach(native(tmp_path, 'call other@PLT'), observations(ast, [1], 'project-identity'))
    target, = facts['externalTransferIdentities']
    hint, = target['compilerDeclarationObservations']
    assert hint['compilerDeclarationNoReturnObserved']
    assert not hint['runtimeNoReturnVerified'] and not hint['machineCallsiteAttributionVerified']
    assert not facts['machineControlPrerequisites']['terminalCallSites'][0]['noReturnVerified']
    # A name-only callee reference, unresolved ID, or indirect call is not a join.
    for bad_ref in ({'kind': 'FunctionDecl', 'id': 'wrong', 'name': 'other'},
                    {'kind': 'VarDecl', 'id': 'callee', 'name': 'other'},
                    {'kind': 'FunctionDecl', 'name': 'other'}):
        changed = deepcopy(ast)
        changed['inner'][1]['inner'][0]['inner'][0]['referencedDecl'] = bad_ref
        assert observations(changed, [1], 'project-identity') == []


def test_argument_function_reference_cannot_impersonate_callee():
    from riscv2x86_py.program_machine_call_declarations import observations
    ast = {'kind': 'TranslationUnitDecl', 'inner': [
        {'kind': 'FunctionDecl', 'id': 'callee', 'mangledName': 'other', 'inner': [{'kind': 'NoReturnAttr'}]},
        {'kind': 'FunctionDecl', 'id': 'owner', 'inner': [{'kind': 'CallExpr', 'inner': [
            {'kind': 'DeclRefExpr', 'referencedDecl': {'kind': 'VarDecl', 'id': 'fp'}},
            {'kind': 'DeclRefExpr', 'referencedDecl': {'kind': 'FunctionDecl', 'id': 'callee'}}]}]}]}
    assert observations(ast, [1], 'project') == []


def test_verification_driver_runs_three_processes_and_refuses_overwrite(machine_project):
    import json
    import os
    from pathlib import Path
    import subprocess
    import sys
    from .test_phase217_machine_prerequisites import analysis_manifest
    manifest = analysis_manifest(machine_project)
    output = manifest.parent / 'exit-check-run'
    cli = Path(__file__).resolve().parents[2] / 'experiment/verify_program_machine.py'
    args = [sys.executable, str(cli), '--manifest', str(manifest), '--function', 'value', '--output', str(output)]
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
    result = subprocess.run(args, capture_output=True, text=True, env=env, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    summary = json.loads((output / 'summary.json').read_text())
    assert list(summary['stageStatuses'].values()) == [0, 0, 0]
    assert summary['checkOutputsMatch'] and not summary['programProofProduced']
    assert (output / 'machine-check-cached.log').read_bytes() == (output / 'machine-check-no-cache.log').read_bytes()
    original = (output / 'summary.json').read_bytes()
    assert subprocess.run(args, capture_output=True, env=env, timeout=20).returncode == 2
    assert (output / 'summary.json').read_bytes() == original


def test_missing_manifest_stops_before_any_output_is_created(tmp_path):
    from pathlib import Path
    import subprocess
    import sys
    cli = Path(__file__).resolve().parents[2] / 'experiment/verify_program_machine.py'
    output = tmp_path / 'output'
    result = subprocess.run([sys.executable, str(cli), '--manifest', str(tmp_path / 'absent'),
                             '--function', 'value', '--output', str(output)], capture_output=True, timeout=20)
    assert result.returncode == 2 and not output.exists()
