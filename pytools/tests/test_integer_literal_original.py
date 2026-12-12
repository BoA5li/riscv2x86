"""The original semantic pipeline lowers only closed reloc-free literals."""

import ctypes
import shutil
import subprocess

import pytest

from .test_wide_integer_original import build, lower


@pytest.mark.parametrize(("encoding", "expected"), [
    ("37550080", 0xffff_ffff_8000_5000),  # lui a0, 0x80005
    ("37f5ff7f", 0x7fff_f000),           # lui a0, 0x7ffff
    ("0565", 0x1000),                    # c.lui a0, 1
    ("1545", 5),                         # c.li a0, 5
])
def test_literal_main_contract_executes(tmp_path, encoding, expected):
    model = build(tmp_path, word=encoding, literal=True, relocation_free=True)
    assert model.value_operation.kind.value == "integer_literal"
    assert model.value_operation.immediate_value == expected
    text, _, _ = lower(model)
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("host GCC required")
    source = tmp_path / "target.c"
    library = tmp_path / "target.so"
    source.write_text(f"unsigned long value(void) {{ unsigned long hi; {text} return hi; }}")
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-Wall", "-Werror",
                    str(source), "-o", str(library)], check=True, capture_output=True)
    fn = ctypes.CDLL(str(library)).value
    fn.argtypes = []
    fn.restype = ctypes.c_uint64
    assert fn() == expected


@pytest.mark.parametrize(("encoding", "reloc_free"), [
    ("37550080", False),
    ("37550080", None),
    ("17650000", True),  # auipc a0, 6: a PC-relative value is not a literal
])
def test_address_or_missing_relocation_authority_is_not_a_literal(tmp_path, encoding, reloc_free):
    model = build(tmp_path, word=encoding, literal=True, relocation_free=reloc_free)
    assert model.value_operation is None


def test_literal_reaches_original_pipeline_archive(tmp_path, monkeypatch):
    import json

    import pypcode

    from riscv2x86_py import pipeline
    from riscv2x86_py.assemble import AssembleResult
    from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
    from riscv2x86_py.runtime_facts import TranslationRuntimeFacts
    from riscv2x86_py.translation_attempt import load_translation_attempt_archive
    from .test_native_instance_binding import example

    _, report, _ = example(name="literal_owner")
    finding = report["findings"][0]
    finding["fileName"] = str(tmp_path / "input.i")
    finding["hasRewriteRange"] = True
    fragment = finding["fragment"]
    fragment.update(fileName=finding["fileName"], id="literal-instance",
                    rawAsmText="lui %0, 0x80005", asmText="lui %0, 0x80005", inputs=[])
    path = tmp_path / "frontend.json"
    path.write_text(json.dumps(report))
    context = pypcode.Context("RISCV:LE:64:default")
    reg = context.registers["a0"]
    resolver = PythonRunRegisterNameResolver({("register", reg.offset, reg.size): "a0"})
    facts = TranslationRuntimeFacts(
        rv_to_operand_index={"a0": 0}, operand_width_bits={0: 64}, text_relocations_absent=True,
    )
    monkeypatch.setattr(pipeline, "assemble", lambda *args, **kwargs: AssembleResult(
        True, bytes.fromhex("37550080"), [], translation_runtime_facts=facts,
    ))
    output = tmp_path / "translated.json"
    pipeline.run(str(path), str(output), register_name_resolver=resolver, verify_enabled=False)
    archived = load_translation_attempt_archive(str(output) + ".attempts.json")
    assert [item.translation_outcome.value for item in archived.attempts] == ["emitted"]
