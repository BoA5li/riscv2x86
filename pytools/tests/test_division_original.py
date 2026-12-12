"""Division uses the existing source-model, candidate, proof and render gates."""

import ctypes
import random
import shutil
import subprocess
from dataclasses import replace

import pytest

from riscv2x86_py import wide_integer_target
from riscv2x86_py.pcode_ir import VarKind
from .test_wide_integer_original import build, lower


@pytest.mark.parametrize("word", [False, True])
@pytest.mark.parametrize("function", [4, 5, 6, 7])
def test_total_division_executes(tmp_path, word, function):
    width = 32 if word else 64
    signed = function % 2 == 0
    remainder = function >= 6
    instruction = 0x02C58500 | (function << 12) | (0x3B if word else 0x33)
    model = build(tmp_path, word=instruction.to_bytes(4, "little").hex())
    expected_kind = (
        ("word_" if word else "") + ("signed_" if signed else "unsigned_")
        + ("remainder" if remainder else "quotient")
    )
    assert model.value_operation.kind.value == expected_kind
    assert model.operation.may_trap is False
    assert not model.operation.has_control_flow
    text, _, _ = lower(model)
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("real host GCC required")
    source = tmp_path / "target.c"
    library = tmp_path / "target.so"
    # Compile two copies in one function as well, so local numeric labels
    # are exercised when the same registered recipe is emitted repeatedly.
    source.write_text(
        "unsigned long eval(unsigned long left, unsigned long right) {"
        f"unsigned long hi; {text} {text} return hi; }}"
    )
    subprocess.run(
        [cc, "-shared", "-fPIC", "-O2", "-Wall", "-Werror", str(source), "-o", str(library)],
        check=True, capture_output=True,
    )
    fn = ctypes.CDLL(str(library)).eval
    fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    fn.restype = ctypes.c_uint64
    mask = (1 << width) - 1
    edges = [0, 1, 2, mask, mask - 1, 1 << (width - 1), (1 << (width - 1)) - 1]
    if word:
        edges += [0xABCDEFFF00000000, 0xABCDEF0180000001]
    pairs = [(a, b) for a in edges for b in edges]
    rng = random.Random(283)
    pairs.extend((rng.getrandbits(64), rng.getrandbits(64)) for _ in range(512))
    def value(a):
        a &= mask
        return a - (1 << width) if signed and a >> (width - 1) else a

    for a, b in pairs:
        n, d = value(a), value(b)
        if d == 0:
            result = n if remainder else -1
        else:
            q = abs(n) // abs(d)
            if (n < 0) != (d < 0):
                q = -q
            result = n - q * d if remainder else q
        result &= mask
        if word:
            result = ctypes.c_int32(result).value
        assert fn(a, b) == ctypes.c_uint64(result).value


@pytest.mark.parametrize("changed", ["guard", "exit", "zero_result"])
def test_division_rejects_unproven_local_paths(tmp_path, changed):
    def mutate(fragment, blocks):
        ops = blocks[0].instructions[0].ops
        if changed == "guard":
            op = next(op for op in ops if op.opcode == "CBRANCH")
            op.inputs[0] = replace(op.inputs[0], offset=2)
        elif changed == "exit":
            op = next(op for op in ops if op.opcode == "BRANCH")
            op.inputs[0] = replace(op.inputs[0], offset=op.inputs[0].offset + 4)
        else:
            op = next(op for op in ops if op.opcode == "INT_NEGATE")
            assert op.inputs[0].kind is VarKind.CONST
            op.inputs[0] = replace(op.inputs[0], offset=1)

    model = build(tmp_path, word="33c5c502", mutation=mutate)
    assert model.value_operation is None
    assert not wide_integer_target.applicable(model)
