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


def _use_direct_division(fragment, blocks):
    from dataclasses import replace
    from riscv2x86_py.division_source import DIVISION_OPS
    from riscv2x86_py.pcode_ir import VarKind

    insn = blocks[0].instructions[0]
    divide = next(op for op in insn.ops if op.opcode in DIVISION_OPS)
    copies = {op.output: op.inputs[0] for op in insn.ops
              if op.opcode == "COPY" and op.output is not None and op.output.kind is VarKind.UNIQUE}
    direct = replace(divide, inputs=[copies.get(var, var) for var in divide.inputs])
    insn.ops[:] = [direct, *[op for op in insn.ops if op.opcode == "INT_SEXT" and op.inputs == [divide.output]]]
    blocks[0].ops[:] = insn.ops


@pytest.mark.parametrize("direct", [False, True], ids=["guarded", "direct"])
@pytest.mark.parametrize("word", [False, True])
@pytest.mark.parametrize("function", [4, 5, 6, 7])
def test_total_division_executes(tmp_path, word, function, direct):
    width = 32 if word else 64
    signed = function % 2 == 0
    remainder = function >= 6
    instruction = 0x02C58500 | (function << 12) | (0x3B if word else 0x33)
    model = build(tmp_path, word=instruction.to_bytes(4, "little").hex(),
                  relocation_free=direct, mutation=_use_direct_division if direct else None)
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


@pytest.mark.parametrize("fault", ["missing_relocation_evidence", "operation", "register", "projection"])
def test_direct_division_rejects_unbound_semantics(tmp_path, fault):
    def mutate(fragment, blocks):
        from dataclasses import replace

        _use_direct_division(fragment, blocks)
        insn = blocks[0].instructions[0]
        divide, extend = insn.ops
        if fault == "operation":
            divide.opcode = "INT_SDIV"
        elif fault == "register":
            divide.inputs[0] = replace(divide.inputs[0], name="a2")
        elif fault == "projection":
            extend.opcode = "INT_ZEXT"

    model = build(tmp_path, word="3bd5c502", mutation=mutate,
                  relocation_free=fault != "missing_relocation_evidence")
    assert model.value_operation is None


@pytest.mark.parametrize(("encoding", "asm", "read_write"), [
    ("33c5c502", "div %0,%1,%2", False),
    ("3bd5c502", "divuw %0,%1,%2", False),
    ("3315b500", "sll %0,%0,%1", True),
])
def test_reported_forms_reach_translation_archive(tmp_path, monkeypatch, encoding, asm, read_write):
    import json
    import pypcode

    from riscv2x86_py import pipeline
    from riscv2x86_py.assemble import AssembleResult
    from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
    from riscv2x86_py.runtime_facts import TranslationRuntimeFacts
    from riscv2x86_py.translation_attempt import load_translation_attempt_archive
    from .test_native_instance_binding import example

    _, report, _ = example()
    finding = report["findings"][0]
    finding.update(fileName=str(tmp_path / "input.c"), hasRewriteRange=True)
    fragment = finding["fragment"]
    fragment.update(fileName=finding["fileName"], id="value-flow-probe", rawAsmText=asm, asmText=asm)
    fragment["inputs"][0]["constraint"] = "r"
    if read_write:
        fragment["outputs"][0]["constraint"] = "+r"
        fragment["inputs"].pop()
    report_path = tmp_path / "frontend.json"
    report_path.write_text(json.dumps(report))
    registers = {f"a{i}": i for i in range(2 if read_write else 3)}
    context = pypcode.Context("RISCV:LE:64:default")
    resolver = PythonRunRegisterNameResolver({
        ("register", context.registers[name].offset, width): name
        for name in registers for width in (4, 8)
    })
    facts = TranslationRuntimeFacts(
        rv_to_operand_index=registers, operand_width_bits={i: 64 for i in registers.values()},
        text_relocations_absent=True,
    )
    monkeypatch.setattr(pipeline, "assemble", lambda *args, **kwargs: AssembleResult(
        True, bytes.fromhex(encoding), [], translation_runtime_facts=facts,
    ))
    if not read_write:
        canonicalize = pipeline.from_lifted

        def direct(*args, **kwargs):
            blocks, summary = canonicalize(*args, **kwargs)
            _use_direct_division(None, blocks)
            return blocks, summary

        monkeypatch.setattr(pipeline, "from_lifted", direct)
    translated = tmp_path / "translated.json"
    pipeline.run(str(report_path), str(translated), register_name_resolver=resolver, verify_enabled=False)
    archive = load_translation_attempt_archive(str(translated) + ".attempts.json")
    assert [item.translation_outcome.value for item in archive.attempts] == ["emitted"]
    assert archive.attempts[0].candidate_replacement
