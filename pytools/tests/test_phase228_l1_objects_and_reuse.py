from copy import deepcopy

import pytest

from riscv2x86_py import l1_machine_relation as relation
from riscv2x86_py import program_machine_inventory as inventory
from riscv2x86_py.verification_session import session
from .test_phase227_l1_machine_relation import interface, rv, branch
from .test_phase217_machine_prerequisites import native


def pointer_interface(arity=1, *, void=False):
    value = interface(arity)
    value['parameters'][0].update(kind='pointer')
    if void: value['return'].update(kind='void', bits=0)
    return value


def contract(*, size=8, writable=True, bindings=None):
    return {'schemaVersion': 'riscv2x86.l1-object-entry-contract.v1',
            'objects': [{'objectId': 'buffer', 'bytes': size, 'alignment': 8,
                         'writable': writable, 'initialized': True}],
            'bindings': bindings or [{'parameterIndex': 0, 'objectId': 'buffer', 'offsetBytes': 0}]}


def test_eight_integer_arguments_join_rv_registers_to_amd64_stack(tmp_path):
    # RV a7 -> a0, x86 eighth argument at entry SP+16.
    result = relation.prove(rv('1385080067800000'), native(tmp_path, 'mov 16(%rsp),%rax\nret'), interface(8))
    assert result['status'] == 'verified', result
    other = tmp_path / 'wrong'; other.mkdir()
    result = relation.prove(rv('1385080067800000'), native(other, 'mov 8(%rsp),%rax\nret'), interface(8))
    assert result['status'] == 'failed', result


def test_void_return_ignores_caller_clobbered_result_register(tmp_path):
    value = interface(0); value['return'].update(kind='void', bits=0)
    result = relation.prove(rv('1305100067800000'), native(tmp_path, 'mov $2,%eax\nret'), value)
    assert result['status'] == 'verified', result


def test_pointer_load_compares_logical_contents_not_physical_addresses(tmp_path):
    result = relation.prove(rv('0335050067800000'), native(tmp_path, 'mov (%rdi),%rax\nret'),
                            pointer_interface(), object_contract=contract())
    assert result['status'] == 'verified', result
    assert result['publicObjectFinalBytesVerified'] and result['declaredInputDomainChecked']
    assert not result['publicMemoryEffectsAbsent'] and not result['allInputBitPatternsChecked']
    assert not result['programEquivalenceProved']


def test_void_store_checks_all_final_object_bytes(tmp_path):
    result = relation.prove(rv('2330b50067800000'), native(tmp_path, 'mov %rsi,(%rdi)\nret'),
                            pointer_interface(2, void=True), object_contract=contract())
    assert result['status'] == 'verified', result
    wrong = tmp_path / 'wrong'; wrong.mkdir()
    result = relation.prove(rv('2330b50067800000'), native(wrong, 'ret'),
                            pointer_interface(2, void=True), object_contract=contract())
    assert result['status'] == 'failed', result


def test_aliases_are_explicit_bindings_to_same_logical_object(tmp_path):
    value = pointer_interface(2); value['parameters'][1]['kind'] = 'pointer'
    entry = contract(bindings=[{'parameterIndex': i, 'objectId': 'buffer', 'offsetBytes': 0} for i in (0, 1)])
    # Store zero through a0, load through a1. Both pointers alias by contract.
    result = relation.prove(rv('2330050003b5050067800000'),
                            native(tmp_path, 'movq $0,(%rdi)\nmov (%rsi),%rax\nret'),
                            value, object_contract=entry)
    assert result['status'] == 'verified', result


@pytest.mark.parametrize('entry', [contract(size=4), contract(writable=False)])
def test_out_of_bounds_or_readonly_store_never_proves(tmp_path, entry):
    result = relation.prove(rv('2330b50067800000'), native(tmp_path, 'mov %rsi,(%rdi)\nret'),
                            pointer_interface(2, void=True), object_contract=entry)
    assert result['status'] == 'inconclusive', result


def test_no_contract_and_uninitialized_contract_do_not_acquire_authority(tmp_path):
    a = rv('0335050067800000'); b = native(tmp_path, 'mov (%rdi),%rax\nret')
    assert relation.prove(a, b, pointer_interface())['reasonCodes'] == ['L1_TYPED_OBJECT_ENTRY_CONTRACT_REQUIRED']
    entry = contract(); entry['objects'][0]['initialized'] = False
    assert relation.prove(a, b, pointer_interface(), object_contract=entry)['status'] == 'inconclusive'


def test_complete_finite_loop_exhaustion_proves_but_budget_cutoff_does_not(tmp_path, monkeypatch):
    source = rv('93023000130515009382f2ff' + branch(5, 0, -8, 1) + '67800000')
    target = native(tmp_path, 'lea 3(%rdi),%rax\nret')
    assert relation.prove(source, target, interface())['status'] == 'verified'
    monkeypatch.setattr(relation, 'MAX_LOOP_VISITS', 2)
    result = relation.prove(source, target, interface())
    assert result['status'] == 'inconclusive' and result['reasonCodes'] == ['L1_LOOP_INVARIANT_REQUIRED']


def test_machine_pure_cache_is_content_keyed_isolated_and_budget_sensitive(tmp_path):
    facts = native(tmp_path, 'mov %rdi,%rax\nret')
    # Native helper retains the actual ELF library alongside its source.
    from pathlib import Path
    library = next(p for p in tmp_path.iterdir() if p.suffix == '.so')
    raw = library.read_bytes(); symbol = facts['functionSymbol']
    with session() as profile:
        first = inventory.derive(raw, symbol)
        expected = deepcopy(first)
        first['instructions'].clear()
        assert inventory.derive(raw, symbol) == expected
        stats = profile.memo['original-machine-interprocedural-facts.v2']
        assert stats['misses'] == 1 and stats['hits'] == 1
    with session(0) as profile:
        assert inventory.derive(raw, symbol) == expected
        assert inventory.derive(raw, symbol) == expected
        assert profile.memo.get('original-machine-interprocedural-facts.v2', {}).get('hits', 0) == 0


def test_decoder_and_policy_changes_are_not_hidden_by_pure_cache(tmp_path, monkeypatch):
    from riscv2x86_py import program_machine_indirect
    facts = native(tmp_path, 'mov %rdi,%rax\nret')
    raw = (tmp_path / 'body.so').read_bytes()
    original = inventory.decoder
    with session() as profile:
        inventory.derive(raw, facts['functionSymbol'])
        monkeypatch.setattr(program_machine_indirect, 'MAX_ROUNDS', program_machine_indirect.MAX_ROUNDS + 1)
        inventory.derive(raw, facts['functionSymbol'])
        monkeypatch.setattr(inventory, 'decoder', lambda machine: dict(original(machine), version='changed'))
        inventory.derive(raw, facts['functionSymbol'])
        assert profile.memo['original-machine-interprocedural-facts.v2']['misses'] == 3


def test_image_byte_changes_rederive_in_same_session(tmp_path):
    facts = native(tmp_path, 'lea 1(%rdi),%rax\nret'); path = tmp_path / 'body.so'
    original = path.read_bytes()
    raw = original.replace(bytes.fromhex('488d4701'), bytes.fromhex('488d4702'))
    assert raw != original
    with session() as profile:
        a = inventory.derive(original, facts['functionSymbol'])
        b = inventory.derive(raw, facts['functionSymbol'])
        assert a['codeDigest'] != b['codeDigest']
        assert profile.memo['original-machine-interprocedural-facts.v2']['misses'] == 2


def test_ninth_argument_is_on_both_stacks_with_different_return_slot_offsets(tmp_path):
    result = relation.prove(rv('0335010067800000'), native(tmp_path, 'mov 24(%rsp),%rax\nret'), interface(9))
    assert result['status'] == 'verified', result


def test_pointer_contract_cannot_hide_reserved_register_clobber(tmp_path):
    # ld gp,0(a0) is a public load. Reserved-register checks must run for
    # this branch too, not only ordinary arithmetic/private-stack outputs.
    result = relation.prove(rv('8331050067800000'), native(tmp_path, 'ret'),
                            pointer_interface(void=True), object_contract=contract())
    assert result['status'] == 'inconclusive', result
    assert 'L1_RESERVED_REGISTER_PUBLIC_LOAD_CLOBBER' in result['reasonCodes']
