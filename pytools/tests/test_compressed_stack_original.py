"""Real compressed p-code goes through the existing private-frame contract."""
import ctypes
import json
import shutil
import subprocess

import pypcode
import pytest

from riscv2x86_py import pipeline
from riscv2x86_py.assemble import AssembleResult
from riscv2x86_py.cfg import build_cfg_from_blocks
from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
from riscv2x86_py.lift import lift
from riscv2x86_py.pcode_ir import from_lifted
from riscv2x86_py.runtime_facts import TranslationRuntimeFacts
from riscv2x86_py.source_model import build_source_semantic_model
from riscv2x86_py.schema import load_report
from riscv2x86_py.translation_attempt import load_translation_attempt_archive

from .test_native_instance_binding import example


ENCODING = bytes.fromhex("7d712ee002654161")


def inputs(tmp_path, *, word=False, signed=True, address_scratch=False):
    _, report, _ = example(name="compressed_frame")
    finding = report["findings"][0]
    finding.update(fileName=str(tmp_path / "input.i"), hasRewriteRange=True)
    asm = "c.addi16sp sp,-16; c.sdsp %1,0(sp); c.ldsp %0,0(sp); c.addi16sp sp,16"
    if word:
        asm = "c.addi16sp sp,-16; c.swsp %1,4(sp); " + (
            "c.lwsp %0,4(sp)" if signed else "lwu %0,4(sp)"
        ) + "; c.addi16sp sp,16"
    if address_scratch:
        asm = "c.addi16sp sp,-32; c.addi4spn a2,sp,16; sw %1,0(a2); lw %0,0(a2); c.addi16sp sp,32"
    fragment = finding["fragment"]
    fragment.update(fileName=finding["fileName"], id="compressed-frame",
                    rawAsmText=asm, asmText=asm, isVolatile=False)
    if address_scratch:
        fragment["clobbers"] = ["a2"]
        fragment["outputs"][0].update(constraint="=&r", isEarlyClobber=True)
    fragment["inputs"].pop()
    fragment["inputs"][0]["constraint"] = "r"
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    c = pypcode.Context("RISCV:LE:64:default")
    names = {("register", c.registers[n].offset, size): n
             for n in ("a0", "a1", "a2", "sp") for size in (4, 8)}
    facts = TranslationRuntimeFacts(rv_to_operand_index={"a0": 0, "a1": 1},
                                    operand_width_bits={0: 64, 1: 64})
    return path, PythonRunRegisterNameResolver(names), facts


ADDRESS_FRAME = "3d7110082320b600032506000561"


@pytest.mark.parametrize(("encoding", "word", "signed", "scratch"), [
    (ENCODING, False, False, False),
    (bytes.fromhex("7d712ec212454161"), True, True, False),
    (bytes.fromhex("7d712ec2036541004161"), True, False, False),
    (bytes.fromhex(ADDRESS_FRAME), True, True, True),
    (bytes.fromhex("3d7110080cc208420561"), True, True, True),
])
def test_compressed_frame_lowers_without_source_stack_identity(tmp_path, monkeypatch, encoding, word, signed, scratch):
    path, resolver, facts = inputs(tmp_path, word=word, signed=signed, address_scratch=scratch)
    monkeypatch.setattr(pipeline, "assemble", lambda *args, **kwargs: AssembleResult(
        True, encoding, [], translation_runtime_facts=facts,
    ))
    output = tmp_path / "translated.json"
    pipeline.run(str(path), str(output), register_name_resolver=resolver, verify_enabled=False)
    archive = load_translation_attempt_archive(str(output) + ".attempts.json")
    assert [item.translation_outcome.value for item in archive.attempts] == ["emitted"], output.read_text()
    record = json.loads(output.read_text())["findings"][0]
    replacement = archive.attempts[0].candidate_replacement
    assert "__builtin_memcpy" in replacement and "%rsp" not in replacement
    assert "virtual-private-frame" in record["approvalArtifact"]["rendererSemanticContractId"]
    assert ("0x80000000ULL" in replacement) is (word and signed)

    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("host GCC required")
    source = tmp_path / "frame.c"
    library = tmp_path / "frame.so"
    source.write_text(f"unsigned long eval(unsigned long left) {{ unsigned long hi; {replacement} return hi; }}")
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-Wall", "-Werror",
                    str(source), "-o", str(library)], check=True, capture_output=True)
    fn = ctypes.CDLL(str(library)).eval
    fn.argtypes = [ctypes.c_uint64]
    fn.restype = ctypes.c_uint64
    values = (0, 1, 0x7fffffff, 0x80000000, 0xffffffff,
              0x8000000000000000, 0xffffffffffffffff, 0x1234567880000001)
    for value in values:
        expected = value
        if word:
            expected = ctypes.c_int32(value).value if signed else ctypes.c_uint32(value).value
        assert fn(value) == ctypes.c_uint64(expected).value


@pytest.mark.parametrize("encoding", [
    "7d7102652ee04161",  # load before initialization
    "7d712ee00265",      # unbalanced exit
    "7d712ee00265416113051500",  # additional visible addi a0,a0,1
    "0808",  # c.addi4spn exports a derived address to a GNU output
    "7d712ec202654161",  # wrong load width and offset (uninitialized)
    "7d712ec21245130515004161",  # visible write following a word load
])
def test_unclosed_compressed_frames_do_not_gain_authority(tmp_path, encoding):
    path, resolver, facts = inputs(tmp_path)
    fragment = load_report(str(path))[0].fragment
    lifted = lift(bytes.fromhex(encoding), xlen=64, register_name_resolver=resolver,
                  require_authoritative_register_names=True)
    assert lifted.ok, lifted.error
    blocks, summary = from_lifted(lifted.insns)
    model = build_source_semantic_model(fragment=fragment, blocks=blocks,
        cfg=build_cfg_from_blocks(blocks), summary=summary, xlen=64, runtime_facts=facts)
    assert not model.stack_frame.scalar_effects_closed

@pytest.mark.parametrize(("encoding", "declared"), [
    (ADDRESS_FRAME, False),
    ("3d7110082330c600032506000561", True),  # store the address, rather than just using it
    ("3d7110082320b60003250600130506000561", True),  # copy the address to a C output
])
def test_stack_address_scratch_cannot_escape(tmp_path, encoding, declared):
    path, resolver, facts = inputs(tmp_path, address_scratch=declared)
    fragment = load_report(str(path))[0].fragment
    lifted = lift(bytes.fromhex(encoding), xlen=64, register_name_resolver=resolver,
                  require_authoritative_register_names=True)
    assert lifted.ok, lifted.error
    blocks, summary = from_lifted(lifted.insns)
    model = build_source_semantic_model(fragment=fragment, blocks=blocks,
        cfg=build_cfg_from_blocks(blocks), summary=summary, xlen=64, runtime_facts=facts)
    assert not model.stack_frame.scalar_effects_closed
