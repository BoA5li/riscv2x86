"""ELF PC-relative low relocations must resolve their own high anchor."""
from riscv2x86_py.assemble import _RawReloc, _finalize_raw_relocs
from riscv2x86_py.schema import AsmFragment, AsmSymbolRef


def test_pcrel_low_uses_exact_section_and_anchor():
    fragment = AsmFragment(symbols=[
        AsmSymbolRef(asmName="first", cName="first"),
        AsmSymbolRef(asmName="second", cName="second"),
    ])
    raw = [
        _RawReloc(32, "PCREL_HI20", "", "first", 0, 1, 13, 2, None),
        _RawReloc(36, "PCREL_HI20", "", "second", 0, 2, 17, 2, None),
        _RawReloc(40, "PCREL_LO12_I", "", ".Lfirst", 0, 3, 0, 2, 2),
        _RawReloc(44, "PCREL_LO12_I", "", ".Lunknown", 8, 4, 0, 2, 2),
        _RawReloc(48, "PCREL_LO12_I", "", ".Lother", 0, 5, 0, 2, 3),
    ]
    high, second, low, unknown, other = _finalize_raw_relocs(raw, fragment, {2: 32, 3: 64})
    assert (high.sym_index, high.addend, second.addend) == (0, 13, 17)
    assert (low.sym_index, low.pcrel_hi_offset, low.symbol_name) == (0, 32, ".Lfirst")
    for unresolved in (unknown, other):
        assert unresolved.sym_index == -1
        assert unresolved.pcrel_hi_offset is None
