"""Real x86 linking and RV-byte SLEIGH fixtures, not guest execution evidence."""
from copy import deepcopy

import pytest
import z3

from riscv2x86_py import l1_machine_relation as relation
from riscv2x86_py import program_machine_inventory as inventory
from riscv2x86_py import native_api_contract as api
from .test_program_machine_inventory import rv_elf
from .test_phase217_machine_prerequisites import native

MODEL = {'__CHAR_BIT__': '8', '__SIZEOF_POINTER__': '8', '__SIZEOF_SHORT__': '2',
         '__SIZEOF_INT__': '4', '__SIZEOF_LONG__': '8', '__SIZEOF_LONG_LONG__': '8'}


def interface(arity=1):
    return api.signature({'type': {'qualType': 'unsigned long (args)'}, 'variadic': False,
        'attributes': [], 'parameters': [{'qualType': 'unsigned long'}] * arity}, MODEL)


def rv(code):
    return inventory._derive_declared_region(rv_elf(bytes.fromhex(code)), 'rv')


def test_all_inputs_addition_not_just_sample_values(tmp_path):
    result = relation.prove(rv('1305150067800000'), native(tmp_path, 'lea 1(%rdi),%rax\nret'), interface())
    assert result['status'] == 'verified', result
    assert result['allInputBitPatternsChecked'] and result['entryExitAndPreservationVerified']
    assert result['publicMemoryEffectsAbsent']
    assert not result['programEquivalenceProved'] and not result['naturalRunImageIdentityVerified']


def test_two_register_arguments_and_unsigned_wrap(tmp_path):
    result = relation.prove(rv('3305b50067800000'),
        native(tmp_path, 'lea (%rdi,%rsi),%rax\nret'), interface(2))
    assert result['status'] == 'verified', result


def test_multiply_high_same_original_machine_semantics(tmp_path):
    result = relation.prove(rv('3335b50267800000'),
        native(tmp_path, 'mov %rdi,%rax\nmul %rsi\nmov %rdx,%rax\nret'), interface(2))
    assert result['status'] == 'verified', result


def test_wrong_value_has_symbolic_counterexample(tmp_path):
    result = relation.prove(rv('1305150067800000'), native(tmp_path, 'lea 2(%rdi),%rax\nret'), interface())
    assert result['status'] == 'failed' and 'L1_FUNCTION_VALUE_COUNTEREXAMPLE' in result['reasonCodes']


def branch(rs1, rs2, displacement, condition=0):
    value = ((displacement >> 12 & 1) << 31 | (displacement >> 5 & 63) << 25 |
             rs2 << 20 | rs1 << 15 | condition << 12 |
             (displacement >> 1 & 15) << 8 | (displacement >> 11 & 1) << 7 | 0x63)
    return value.to_bytes(4, 'little').hex()


def test_all_feasible_branch_paths_return_equivalent_values(tmp_path):
    code = branch(10, 0, 12) + '13051500678000001305200067800000'
    target = native(tmp_path, 'test %rdi,%rdi\nje 1f\nlea 1(%rdi),%rax\nret\n1: mov $2,%eax\nret')
    result = relation.prove(rv(code), target, interface())
    assert result['status'] == 'verified' and result['returnPathCounts'] == [2, 2], result


def test_unreachable_unsupported_instruction_is_not_a_reachable_effect(tmp_path):
    target = native(tmp_path, 'mov %rdi,%rax\nret\nud2')
    assert relation.prove(rv('1305050067800000'), target, interface())['status'] == 'verified'


@pytest.mark.parametrize('body', ['mov $1,%rbx\nmov %rdi,%rax\nret', 'std\nmov %rdi,%rax\nret'])
def test_callee_saved_and_direction_flag_violations_fail(tmp_path, body):
    result = relation.prove(rv('1305050067800000'), native(tmp_path, body), interface())
    assert result['status'] == 'failed' and result['reasonCodes'] == ['L1_FUNCTION_ABI_COUNTEREXAMPLE:target']


def test_return_address_bytes_are_independent_across_isas(tmp_path):
    result = relation.prove(rv('1385000067800000'),
        native(tmp_path, 'mov (%rsp),%rax\nret'), interface())
    assert result['status'] == 'failed', result


def test_reserved_rv_gp_cannot_be_temporarily_clobbered_then_restored(tmp_path):
    # t0=gp; gp=1; gp=t0; return a0. Exit-only preservation would miss this.
    result = relation.prove(rv('93820100930110009381020067800000'),
        native(tmp_path, 'mov %rdi,%rax\nret'), interface())
    assert result['status'] == 'failed' and result['reasonCodes'] == ['L1_FUNCTION_ABI_COUNTEREXAMPLE:source']


def test_partial_register_write_does_not_erase_unknown_high_bytes(tmp_path):
    # RV64 slli/srli zero-extends the low 32 bits; an AX-only write cannot.
    result = relation.prove(rv('131505021355050267800000'),
        native(tmp_path, 'mov %di,%ax\nret'), interface())
    assert result['status'] == 'failed', result


def test_private_frames_and_byte_bound_saved_values_are_proved(tmp_path):
    source = rv('130101ff2334110023308100130405001305150003340100833081001301010167800000')
    target = native(tmp_path, 'push %rbp\nmov %rsp,%rbp\nmov %rdi,-8(%rbp)\n'
                             'mov -8(%rbp),%rax\nadd $1,%rax\npop %rbp\nret')
    result = relation.prove(source, target, interface())
    assert result['status'] == 'verified', result
    assert result['requiredPrivateStackBytes'] == [16, 16]


def test_private_slot_alias_clobber_breaks_register_restoration(tmp_path):
    target = native(tmp_path, 'push %rbp\nmovq $0,(%rsp)\nmov %rdi,%rax\npop %rbp\nret')
    result = relation.prove(rv('1305050067800000'), target, interface())
    assert result['status'] == 'failed', result


def test_uninitialized_private_bytes_do_not_become_zero(tmp_path):
    result = relation.prove(rv('1305050067800000'), native(tmp_path, 'mov -8(%rsp),%rax\nret'), interface())
    assert result['status'] == 'failed', result


def test_return_slot_overwrite_is_not_private_local_storage(tmp_path):
    result = relation.prove(rv('1305050067800000'), native(tmp_path, 'movq $0,(%rsp)\nmov %rdi,%rax\nret'), interface())
    assert result['status'] == 'inconclusive', result


def test_unproved_private_alignment_and_vector_memory_are_not_silently_nonfaulting(tmp_path):
    for name, body in [('unaligned', 'mov %rdi,-9(%rsp)\nmov %rdi,%rax\nret'),
                       ('vector', 'movdqa %xmm0,-16(%rsp)\nmov %rdi,%rax\nret')]:
        folder = tmp_path / name; folder.mkdir()
        result = relation.prove(rv('1305050067800000'), native(folder, body), interface())
        assert result['status'] == 'inconclusive', result


def test_original_translation_candidate_cross_compiles_and_proves(tmp_path):
    import shutil
    import subprocess
    from .test_native_integer_translation import planned
    from riscv2x86_py import native_project_translation as translation
    source_cc = shutil.which('riscv64-linux-gnu-gcc')
    target_cc = shutil.which('gcc')
    if source_cc is None or target_cc is None:
        pytest.skip('real RV64 and x86 compilers required; not counted as guest validation')
    raw, _, edit = planned()
    candidate = translation.preserve_edits(raw, [edit])
    for optimization in ('-O0', '-O2', '-O3'):
        pair = []
        for side, cc, data, flags in (
                ('source', source_cc, raw, ['-march=rv64gc', '-mabi=lp64d']),
                ('target', target_cc, candidate, [])):
            source = tmp_path / (side + '.c'); source.write_bytes(data)
            output = tmp_path / (side + optimization + '.so')
            subprocess.run([cc, optimization, '-shared', '-fPIC', *flags, str(source), '-o', str(output)],
                           check=True, capture_output=True)
            pair.append(inventory._derive_declared_region(output.read_bytes(), 'entry'))
        result = relation.prove(*pair, interface(2))
        assert result['status'] == 'verified', (optimization, result)


@pytest.mark.parametrize('body', ['mov (%rdi),%rax\nret', 'mov %rdi,(%rsi)\nret',
    'call other@PLT\nret', 'jmp *%rdi', 'pxor %xmm0,%xmm0\nret'])
def test_unmodelled_access_calls_indirection_and_state_stay_inconclusive(tmp_path, body):
    result = relation.prove(rv('1305050067800000'), native(tmp_path, body), interface())
    assert result['status'] == 'inconclusive' and result['reasonCodes'], result


def test_loop_requires_invariant_not_a_bounded_unroll_pass(tmp_path):
    result = relation.prove(rv('6f000000'), native(tmp_path, 'mov %rdi,%rax\nret'), interface())
    assert result['status'] == 'inconclusive' and result['reasonCodes'] == ['L1_LOOP_INVARIANT_REQUIRED']


def test_pointer_domain_cannot_be_relabelled_scalar(tmp_path):
    contract = interface(); contract['parameters'][0]['kind'] = 'pointer'
    result = relation.prove(rv('1305050067800000'), native(tmp_path, 'mov %rdi,%rax\nret'), contract)
    assert result['status'] == 'inconclusive'


def test_solver_unknown_and_budget_never_verify(tmp_path, monkeypatch):
    a = rv('1305050067800000'); b = native(tmp_path, 'mov %rdi,%rax\nret')
    monkeypatch.setattr(relation, 'MAX_STEPS', 0)
    assert relation.prove(a, b, interface())['status'] == 'inconclusive'
    monkeypatch.setattr(relation, 'MAX_STEPS', 8192)
    monkeypatch.setattr(z3.Solver, 'check', lambda self: z3.unknown)
    assert relation.prove(a, b, interface())['reasonCodes'] == ['L1_RELATION_SOLVER_UNKNOWN']


@pytest.mark.parametrize('width', [8, 16, 64])
def test_carry_borrow_and_extension_semantics_against_integer_oracle(width):
    mask = (1 << width) - 1
    values = [0, 1, (1 << (width-1)) - 1, 1 << (width-1), mask]
    signed = lambda x: x - (1 << width) if x & (1 << (width-1)) else x
    for a in values:
        for b in values:
            args = [z3.BitVecVal(a, width), z3.BitVecVal(b, width)]
            expected = {
                'INT_CARRY': int(a + b > mask),
                'INT_SCARRY': int(not -(1 << (width-1)) <= signed(a) + signed(b) < 1 << (width-1)),
                'INT_SBORROW': int(not -(1 << (width-1)) <= signed(a) - signed(b) < 1 << (width-1)),
            }
            for op, wanted in expected.items():
                assert z3.simplify(relation.integer_op(op, args, 8)).as_long() == wanted


def test_large_shift_count_is_not_truncated_before_saturation():
    for op, expected in [('INT_LEFT', 0), ('INT_RIGHT', 0), ('INT_SRIGHT', 255)]:
        result = relation.integer_op(op, [z3.BitVecVal(128, 8), z3.BitVecVal(256, 64)], 8)
        assert z3.simplify(result).as_long() == expected
