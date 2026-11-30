"""Arithmetic target propagation and range witnesses; no invented machine authority."""
from copy import deepcopy
import struct

import pytest

from riscv2x86_py import program_machine_indirect as indirect
from riscv2x86_py import program_machine_inventory as inventory
from .test_phase217_machine_prerequisites import native, var, op
from .test_program_machine_inventory import rv_elf


def result(code, numbers, sizes, width):
    args = [var('const', value, size) for value, size in zip(numbers, sizes)]
    out = var('register', 0, width)
    state = indirect._step(op(code, args, out), {})
    return state.get(('register', 0, width))


@pytest.mark.parametrize('code,numbers,sizes,width,expected', [
    ('INT_SRIGHT', [0x80, 1], [1, 1], 1, {0xc0}),
    ('INT_SRIGHT', [0x80, 255], [1, 1], 1, {255}),
    ('INT_SRIGHT', [0x7f, 255], [1, 1], 1, {0}),
    ('SUBPIECE', [0x12345678, 1], [4, 4], 2, {0x3456}),
    ('PIECE', [0x12, 0x34], [1, 1], 2, {0x1234}),
    ('INT_SDIV', [249, 3], [1, 1], 1, {254}),
    ('INT_SREM', [249, 3], [1, 1], 1, {255}),
    ('INT_SDIV', [7, 253], [1, 1], 1, {254}),
    ('INT_SREM', [7, 253], [1, 1], 1, {1}),
    ('INT_DIV', [255, 2], [1, 1], 1, {127}),
    ('INT_REM', [255, 6], [1, 1], 1, {3}),
    ('INT_SLESS', [255, 1], [1, 1], 1, {1}),
    ('INT_LESS', [255, 1], [1, 1], 1, {0}),
    ('INT_EQUAL', [9, 9], [8, 8], 1, {1}),
    ('POPCOUNT', [0xf1], [1], 1, {5}),
])
def test_finite_arithmetic_has_exact_width_and_signedness(code, numbers, sizes, width, expected):
    assert result(code, numbers, sizes, width) == frozenset(expected)


@pytest.mark.parametrize('code,numbers,sizes,width', [
    ('INT_DIV', [9, 0], [8, 8], 8),
    ('INT_REM', [9, 0], [8, 8], 8),
    ('INT_SDIV', [128, 255], [1, 1], 1),
    ('INT_SREM', [128, 255], [1, 1], 1),
    ('SUBPIECE', [0x1234, 2], [2, 4], 1),
    ('PIECE', [1, 2], [1, 1], 4),
])
def test_exceptional_or_invalid_tuples_remain_unknown(code, numbers, sizes, width):
    assert result(code, numbers, sizes, width) is None


def test_one_zero_divisor_cannot_be_dropped_from_a_finite_set():
    args = [var('const', 9), var('register', 8)]
    state = {('register', 8, 8): frozenset([0, 3])}
    after = indirect._step(op('INT_DIV', args, var('register', 0)), state)
    assert ('register', 0, 8) not in after


@pytest.mark.parametrize('divisor,expected', [(3, {0, 1, 2}), (0, None), (65, None)])
def test_unsigned_remainder_bounds_unknown_input_without_observed_samples(divisor, expected):
    after = indirect._step(op('INT_REM', [var('register', 8), var('const', divisor)], var('register', 0)), {})
    assert after.get(('register', 0, 8)) == (frozenset(expected) if expected is not None else None)


def test_real_sar_target_computation_flows_into_original_frame_checker(tmp_path):
    f = native(tmp_path, 'lea 1f(%rip),%rax\nsar $1,%rax\nshl $1,%rax\njmp *%rax\n.p2align 1\n1: ret')
    cfg = f['machineControlPrerequisites']
    assert cfg['indirectControlTargets'][0]['allTargetsInternalInstructionBoundaries']
    assert cfg['normalControlFlowClosed']
    assert f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']
    assert not cfg['machineAbiClosureVerified']
    assert not f['candidateInstructionExecutionCoverageVerified']


def test_unknown_loaded_target_exposes_its_address_definitions_without_a_memory_proof():
    a, b = var('register', 0), var('register', 8)
    nodes = {(0, 0): op('COPY', [var('const', 8192)], b),
             (4, 0): op('LOAD', [{'addressSpace': 'ram'}, b], a),
             (8, 0): op('BRANCHIND', [a])}
    starts = {n[0]: n for n in nodes}
    edges = {(0, 0): [((4, 0), 'flow')], (4, 0): [((8, 0), 'flow')], (8, 0): []}
    target, = indirect.resolve(nodes, starts, edges, (0, 0))
    assert not target['allTargetsInternalInstructionBoundaries']
    assert target['targetAddresses'] is None
    evidence = target['valueDependencies']
    assert evidence['complete']
    assert {d['operation']['opcode'] for d in evidence['definitions']} == {'COPY', 'LOAD'}


def test_partial_target_write_is_reported_as_a_dependency_barrier():
    a = var('register', 0)
    nodes = {(0, 0): op('COPY', [var('const', 8)], a),
             (4, 0): op('COPY', [var('register', 16, 1)], var('register', 0, 1)),
             (8, 0): op('BRANCHIND', [a])}
    edges = {(0, 0): [((4, 0), 'flow')], (4, 0): [((8, 0), 'flow')], (8, 0): []}
    target, = indirect.resolve(nodes, {n[0]: n for n in nodes}, edges, (0, 0))
    assert not target['allTargetsInternalInstructionBoundaries']
    assert target['valueDependencies']['definitions'][0]['disposition'] == 'partial-overlapping-write'


def test_slice_budget_never_turns_a_diagnostic_into_target_authority():
    a = var('register', 0)
    nodes = {(0, 0): op('COPY', [var('const', 8)], a),
             (4, 0): op('BRANCHIND', [a])}
    edges = {(0, 0): [((4, 0), 'flow')], (4, 0): []}
    trace = indirect._dependencies(nodes, edges, (4, 0), a, limit=0)
    assert not trace['complete'] and trace['definitions'] == []


def test_rv_range_truncation_is_classified_without_extending_or_proving_the_function():
    raw = bytearray(rv_elf(bytes.fromhex('13051500e31b08fc67800000')))
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    symoff = struct.unpack_from('<Q', raw, shoff + 2 * 64 + 24)[0]
    struct.pack_into('<Q', raw, symoff + 24 + 16, 6)
    f = inventory.derive(bytes(raw), 'rv')
    gap, = f['gaps']
    assert gap == {'reasonCode': 'MACHINE_DECLARED_RANGE_TRUNCATES_INSTRUCTION',
                   'address': 4100, 'requiredBytes': 4, 'availableBytes': 2}
    assert f['byteSize'] == 6 and f['decodedByteCount'] == 4
    witness = f['extentEvidence']
    assert witness['bytesAfterDeclaredEnd'] == '08fc67800000'
    assert not witness['codeRegionExtended'] and not witness['functionExtentVerified']
    assert not f['derivedCallContracts']['rootContract']['normalFrameTransferVerified']


def test_complete_rv_and_compressed_parcels_remain_on_original_decoder():
    f = inventory.derive(rv_elf(bytes.fromhex('010067800000')), 'rv')
    assert f['linearByteDecodeComplete'] and not f['gaps']
    assert [r['size'] for r in f['instructions']] == [2, 4]
    assert not f['extentEvidence']['codeRegionExtended']
