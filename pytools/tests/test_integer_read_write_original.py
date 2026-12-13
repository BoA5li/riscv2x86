"""Read/write operands retain both the pre-state input and final output."""
import ctypes
import shutil
import subprocess

import pytest

from riscv2x86_py import wide_integer_target
from .test_wide_integer_original import build, lower


def encoding(function, *, word=False, reverse=False):
    lhs, rhs = (11, 10) if reverse else (10, 11)
    bits = (1 << 25) | (rhs << 20) | (lhs << 15) | (function << 12) | (10 << 7)
    return (bits | (0x3B if word else 0x33)).to_bytes(4, "little").hex()


@pytest.mark.parametrize("function,word", [(1, False), (2, False), (3, False), (0, True),
                                           (4, False), (5, False), (6, True), (7, True)])
@pytest.mark.parametrize("reverse", [False, True])
def test_read_write_renders_one_output_and_executes(tmp_path, function, word, reverse):
    def read_write(fragment, blocks):
        fragment.outputs[0].constraint = "+&r" if reverse else "+r"
        fragment.outputs[0].isEarlyClobber = reverse

    model = build(tmp_path, word=encoding(function, word=word, reverse=reverse),
                  immediate=True, mutation=read_write)
    assert model.value_operation is not None
    if function != 3:
        assert model.value_operation.input_operand_indexes == ((1, 0) if reverse else (0, 1))
    else:
        assert set(model.value_operation.input_operand_indexes) == {0, 1}
    text, _, _ = lower(model)
    assert ('"+&r"(hi)' if reverse else '"+r"(hi)') in text
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("host GCC required")
    source = tmp_path / "read_write.c"
    obj = tmp_path / "read_write.so"
    source.write_text(f"unsigned long run(unsigned long hi, unsigned long left) {{ {text} return hi; }}")
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-Wall", "-Werror", str(source), "-o", str(obj)],
                   check=True, capture_output=True)
    fn = ctypes.CDLL(str(obj)).run
    fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    fn.restype = ctypes.c_uint64
    mask = (1 << 64) - 1
    edges = (0, 1, mask, 1 << 63, 1 << 31, 0x1234567880000001)
    for a in edges:
        for b in edges:
            lhs, rhs = (b, a) if reverse else (a, b)
            if function in (1, 2, 3):
                lhs = ctypes.c_int64(lhs).value if function != 3 else lhs
                rhs = ctypes.c_int64(rhs).value if function == 1 else rhs
                expected = (lhs * rhs) >> 64
            elif function == 0:
                expected = ctypes.c_int32(lhs * rhs).value
            elif word:
                cast = ctypes.c_int32 if function == 6 else ctypes.c_uint32
                lhs, rhs = cast(lhs).value, cast(rhs).value
                if rhs:
                    quotient = abs(lhs) // abs(rhs)
                    if (lhs < 0) != (rhs < 0):
                        quotient = -quotient
                    lhs -= quotient * rhs
                expected = ctypes.c_int32(lhs).value
            elif not rhs:
                expected = -1
            elif function == 5:
                expected = lhs // rhs
            else:
                lhs, rhs = ctypes.c_int64(lhs).value, ctypes.c_int64(rhs).value
                expected = abs(lhs) // abs(rhs)
                if (lhs < 0) != (rhs < 0):
                    expected = -expected
            assert fn(a, b) == expected & mask


def test_read_write_requires_proved_lvalue_evaluation(tmp_path):
    def changed(fragment, blocks):
        fragment.outputs[0].constraint = "+r"
        fragment.outputs[0].compilerType["expressionRepeatable"] = False

    model = build(tmp_path, word=encoding(2), immediate=True, mutation=changed)
    assert not wide_integer_target.applicable(model)


@pytest.mark.parametrize(("tied", "function"), [(False, 2), (True, 2), (True, 4)])
def test_read_write_reaches_original_pipeline(tmp_path, monkeypatch, tied, function):
    import json

    import pypcode

    from riscv2x86_py import pipeline
    from riscv2x86_py.assemble import AssembleResult, materialize_template
    from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
    from riscv2x86_py.runtime_facts import build_assembled_translation_runtime_facts
    from riscv2x86_py.schema import load_report
    from riscv2x86_py.translation_attempt import load_translation_attempt_archive
    from .test_native_instance_binding import example

    _, report, _ = example(name="ordered_read_write")
    finding = report["findings"][0]
    finding.update(fileName=str(tmp_path / "input.i"), hasRewriteRange=True)
    fragment = finding["fragment"]
    mnemonic = "mulhsu" if function == 2 else "div"
    asm = f"{mnemonic} %0, %1, %0"
    fragment.update(fileName=finding["fileName"], id="read-write-product", rawAsmText=asm, asmText=asm)
    fragment["outputs"][0]["constraint"] = "=r" if tied else "+r"
    if tied:
        fragment.update(rawAsmText=f"{mnemonic} %0, %1, %2", asmText=f"{mnemonic} %0, %1, %2")
        fragment["inputs"][1].update(constraint="0", isTied=True)
    else:
        fragment["inputs"].pop()
    fragment["inputs"][0]["constraint"] = "r"
    path = tmp_path / "frontend.json"
    path.write_text(json.dumps(report))
    context = pypcode.Context("RISCV:LE:64:default")
    materialized = materialize_template(load_report(str(path))[0].fragment)
    facts = build_assembled_translation_runtime_facts(
        operand_bindings=materialized.operand_bindings,
        operand_width_bits={index: 64 for index in range(3 if tied else 2)},
        matching_constraints={2: 0} if tied else {},
    )
    registers = {("register", context.registers[name].offset, 8): name
                 for name in facts.rv_to_operand_index}
    def reg(index):
        name = next(key for key, value in facts.rv_to_operand_index.items() if index == value)
        return (context.registers[name].offset - context.registers["zero"].offset) // 8
    word = (1 << 25) | (reg(0) << 20) | (reg(1) << 15) | (function << 12) | (reg(0) << 7) | 0x33
    monkeypatch.setattr(pipeline, "assemble", lambda *args, **kwargs: AssembleResult(
        True, word.to_bytes(4, "little"), [], translation_runtime_facts=facts,
    ))
    result = tmp_path / "translated.json"
    pipeline.run(str(path), str(result), register_name_resolver=PythonRunRegisterNameResolver(registers),
                 verify_enabled=False)
    archive = load_translation_attempt_archive(str(result) + ".attempts.json")
    assert [item.translation_outcome.value for item in archive.attempts] == ["emitted"]
    output = archive.attempts[0].candidate_replacement
    if tied:
        assert '"=r"(hi)' in output and '"0"(right)' in output
    else:
        assert '"+r"(hi)' in output
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("host GCC required")
    source = tmp_path / "matching.c"
    obj = tmp_path / "matching.so"
    if tied:
        source.write_text(f"unsigned long run(unsigned long left, unsigned long right) {{"
                          f"unsigned long hi; {output} return hi; }}")
    else:
        source.write_text(f"unsigned long run(unsigned long left, unsigned long hi) {{"
                          f"{output} return hi; }}")
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-Wall", "-Werror", str(source), "-o", str(obj)],
                   check=True, capture_output=True)
    fn = ctypes.CDLL(str(obj)).run
    fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    fn.restype = ctypes.c_uint64
    assert fn((1 << 64) - 8, 2) == (1 << 64) - (1 if function == 2 else 4)


@pytest.mark.parametrize(("encoding", "mnemonic", "calculate"), [
    ("3315b500", "shl", lambda value, count: value << count),
    ("3355b500", "shr", lambda value, count: value >> count),
    ("3355b540", "sar", lambda value, count: ctypes.c_int64(value).value >> count),
])
def test_register_shift_preserves_read_write_operand(tmp_path, encoding, mnemonic, calculate):
    def read_write(fragment, blocks):
        fragment.outputs[0].constraint = "+r"

    model = build(tmp_path, word=encoding, immediate=True, mutation=read_write)
    assert model.value_operation.input_operand_indexes == (0, 1)
    contract = "x86.gnu-att.gpr.out-gpr-variable-shift.u32-u64.v1"
    text, _, _ = lower(model, contract)
    assert f"{mnemonic}q %b1, %0" in text
    assert '"+r"(hi)' in text and '"c"(left)' in text
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("host GCC required")
    source = tmp_path / "shift.c"
    obj = tmp_path / "shift.so"
    source.write_text(f"unsigned long run(unsigned long hi, unsigned long left) {{ {text} return hi; }}")
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-Werror", str(source), "-o", str(obj)],
                   check=True, capture_output=True)
    fn = ctypes.CDLL(str(obj)).run
    fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    fn.restype = ctypes.c_uint64
    for value in (0, 1, 0x8000000000000001, 0xffffffffffffffff):
        for count in (0, 1, 31, 32, 63, 64, 65, 255):
            assert fn(value, count) == calculate(value, count & 63) & ((1 << 64) - 1)


def test_read_write_shift_rejects_wrong_count_mask(tmp_path):
    from dataclasses import replace

    def wrong_mask(fragment, blocks):
        fragment.outputs[0].constraint = "+r"
        subtract = next(op for op in blocks[0].ops if op.opcode == "INT_SUB")
        subtract.inputs[1] = replace(subtract.inputs[1], offset=2)

    model = build(tmp_path, word="3315b500", immediate=True, mutation=wrong_mask)
    assert model.value_operation is None
