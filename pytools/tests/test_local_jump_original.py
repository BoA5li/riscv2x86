"""Direct local transfers are derived from the lifted CFG."""

import ctypes
import shutil
import subprocess
from dataclasses import replace

import pytest

from .test_wide_integer_original import build, lower


CONTRACT = "x86.gnu-att.local-unconditional-jump.direct-copy.u32-u64.v2"


@pytest.mark.parametrize(("encoding", "hops"), [
    ("6f00400013850500", 1),          # jal x0,+4; mv a0,a1
    ("09a013850500", 1),              # c.j +2; mv a0,a1
    ("6f00400009a013850500", 2),      # jal x0,+4; c.j +2; mv a0,a1
    ("6f00400009a02e85", 2),          # jal x0,+4; c.j +2; c.mv a0,a1
])
def test_local_jump_path_is_preserved(tmp_path, encoding, hops):
    model = build(tmp_path, word=encoding, immediate=True, relocation_free=True)
    assert model.local_unconditional_jump.jump_count == hops
    text, _, _ = lower(model, CONTRACT)
    assert text.count("jmp 1f") == hops
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("host GCC required")
    source = tmp_path / "jump.c"
    library = tmp_path / "jump.so"
    source.write_text(
        "unsigned long eval(unsigned long left) {"
        f"unsigned long hi; {text} {text} return hi; }}"
    )
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-Wall", "-Werror",
                    str(source), "-o", str(library)], check=True, capture_output=True)
    fn = ctypes.CDLL(str(library)).eval
    fn.argtypes = [ctypes.c_uint64]
    fn.restype = ctypes.c_uint64
    for value in (0, 1, 1 << 63, (1 << 64) - 1):
        assert fn(value) == value


@pytest.mark.parametrize("encoding", [
    "09a001a013850500",  # c.j +2; c.j 0; mv a0,a1
    "6f00800013850500",  # jal x0,+8 exits the fragment
    "828513850500",      # c.jr a1; mv a0,a1
    "ef00400013850500",  # jal ra,+4 writes the link register
])
def test_local_jump_rejects_nonlocal_or_cyclic_paths(tmp_path, encoding):
    model = build(tmp_path, word=encoding, immediate=True, relocation_free=True)
    assert model.local_unconditional_jump is None


def test_local_jump_rejects_conflicting_edge_evidence(tmp_path):
    def alter(fragment, blocks):
        op = next(op for op in blocks[0].ops if op.opcode == "BRANCH")
        op.inputs[0] = replace(op.inputs[0], offset=blocks[-1].addr)

    model = build(tmp_path, word="6f00400009a013850500", immediate=True, mutation=alter, relocation_free=True)
    assert model.local_unconditional_jump is None



def test_mixed_length_jump_chain_reaches_original_pipeline(tmp_path, monkeypatch):
    import json

    import pypcode

    from riscv2x86_py import pipeline
    from riscv2x86_py.assemble import AssembleResult
    from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
    from riscv2x86_py.runtime_facts import TranslationRuntimeFacts
    from riscv2x86_py.translation_attempt import load_translation_attempt_archive
    from .test_native_instance_binding import example

    _, report, _ = example(name="jump_owner")
    finding = report["findings"][0]
    finding["fileName"] = str(tmp_path / "input.i")
    finding["hasRewriteRange"] = True
    fragment = finding["fragment"]
    asm = "jal x0, 1f; 1: c.j 2f; 2: c.mv %0, %1"
    fragment.update(fileName=finding["fileName"], id="jump-instance", rawAsmText=asm, asmText=asm)
    fragment["inputs"].pop()
    fragment["inputs"][0]["constraint"] = "r"
    path = tmp_path / "frontend.json"
    path.write_text(json.dumps(report))
    context = pypcode.Context("RISCV:LE:64:default")
    names = {("register", context.registers[n].offset, context.registers[n].size): n
             for n in ("a0", "a1")}
    resolver = PythonRunRegisterNameResolver(names)
    facts = TranslationRuntimeFacts(rv_to_operand_index={"a0": 0, "a1": 1},
                                    operand_width_bits={0: 64, 1: 64}, text_relocations_absent=True)
    monkeypatch.setattr(pipeline, "assemble", lambda *args, **kwargs: AssembleResult(
        True, bytes.fromhex("6f00400009a02e85"), [], translation_runtime_facts=facts,
    ))
    output = tmp_path / "translated.json"
    pipeline.run(str(path), str(output), register_name_resolver=resolver, verify_enabled=False)
    archived = load_translation_attempt_archive(str(output) + ".attempts.json")
    assert [item.translation_outcome.value for item in archived.attempts] == ["emitted"]

@pytest.mark.parametrize("relocation_free", [False, None])
def test_jump_chain_requires_relocation_authority(tmp_path, relocation_free):
    model = build(tmp_path, word="6f00400009a013850500", immediate=True,
                  relocation_free=relocation_free)
    assert model.local_unconditional_jump is None
