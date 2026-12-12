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


def test_read_write_reaches_original_pipeline(tmp_path, monkeypatch):
    import json

    import pypcode

    from riscv2x86_py import pipeline
    from riscv2x86_py.assemble import AssembleResult
    from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
    from riscv2x86_py.runtime_facts import TranslationRuntimeFacts
    from riscv2x86_py.translation_attempt import load_translation_attempt_archive
    from .test_native_instance_binding import example

    _, report, _ = example(name="ordered_read_write")
    finding = report["findings"][0]
    finding.update(fileName=str(tmp_path / "input.i"), hasRewriteRange=True)
    fragment = finding["fragment"]
    asm = "mulhsu %0, %1, %0"
    fragment.update(fileName=finding["fileName"], id="read-write-product", rawAsmText=asm, asmText=asm)
    fragment["outputs"][0]["constraint"] = "+r"
    fragment["inputs"].pop()
    fragment["inputs"][0]["constraint"] = "r"
    path = tmp_path / "frontend.json"
    path.write_text(json.dumps(report))
    context = pypcode.Context("RISCV:LE:64:default")
    registers = {("register", context.registers[name].offset, 8): name for name in ("a0", "a1")}
    facts = TranslationRuntimeFacts(rv_to_operand_index={"a0": 0, "a1": 1},
                                    operand_width_bits={0: 64, 1: 64})
    monkeypatch.setattr(pipeline, "assemble", lambda *args, **kwargs: AssembleResult(
        True, bytes.fromhex(encoding(2, reverse=True)), [], translation_runtime_facts=facts,
    ))
    result = tmp_path / "translated.json"
    pipeline.run(str(path), str(result), register_name_resolver=PythonRunRegisterNameResolver(registers),
                 verify_enabled=False)
    archive = load_translation_attempt_archive(str(result) + ".attempts.json")
    assert [item.translation_outcome.value for item in archive.attempts] == ["emitted"]
    assert '"+r"(hi)' in archive.attempts[0].candidate_replacement
