"""Prove linker edits to stack protector sequences outside the projected subject."""
from io import BytesIO
from struct import unpack_from, pack_into

from .l3_local_region import instructions
from .l3_trace_support import run


def _elf(image):
    from elftools.elf.elffile import ELFFile
    return ELFFile(BytesIO(image.data))


def _binding(image, slot, kind, name):
    """Resolve a unique dynamic relocation and its versioned import."""
    elf = _elf(image)
    hits = [(s, r) for s in elf.iter_sections()
            if s['sh_type'] == 'SHT_RELA' and s['sh_flags'] & 2
            for r in s.iter_relocations() if r['r_offset'] == slot]
    if len(hits) != 1:
        return None
    section, rel = hits[0]
    table = elf.get_section(section['sh_link'])
    idx = rel['r_info_sym']
    if (table['sh_type'] != 'SHT_DYNSYM' or rel['r_info_type'] != kind
            or rel['r_addend'] or not idx or idx >= table.num_symbols()):
        return None
    sym = table.get_symbol(idx)
    if (sym.name != name or sym['st_info']['bind'] != 'STB_GLOBAL'
            or sym['st_other']['visibility'] != 'STV_DEFAULT'):
        return None
    if kind == 4:  # RV64 COPY
        if sym['st_value'] != slot or sym['st_size'] != 8 or sym['st_info']['type'] != 'STT_OBJECT':
            return None
    elif sym['st_shndx'] != 'SHN_UNDEF' or sym['st_info']['type'] != 'STT_FUNC':
        return None
    versions = elf.get_section_by_name('.gnu.version')
    needs = elf.get_section_by_name('.gnu.version_r')
    if versions is None or needs is None or versions['sh_link'] != section['sh_link']:
        return None
    version = versions.get_symbol(idx)['ndx']
    matches = [(lib.name, aux.name) for lib, entries in needs.iter_versions()
               for aux in entries if aux['vna_other'] == version]
    return matches[0] if len(matches) == 1 else None


def _stub(image, pc, length):
    sections = [s for s in _elf(image).iter_sections() if s.name == '.plt'
                and s['sh_flags'] & 6 == 6 and s['sh_addr'] <= pc
                and pc + length <= s['sh_addr'] + s['sh_size']]
    if len(sections) != 1 or (pc - sections[0]['sh_addr']) % 16:
        return b''
    s = sections[0]
    return image.slice(s['sh_offset'] + pc - s['sh_addr'], length)


def _x86_call(image, pc, raw):
    if len(raw) != 5 or raw[0] != 0xe8:
        return None
    dest = pc + 5 + unpack_from('<i', raw, 1)[0]
    stub = _stub(image, dest, 6)
    if stub[:2] != b'\xff\x25':
        return None
    slot = dest + 6 + unpack_from('<i', stub, 2)[0]
    return _binding(image, slot, 7, '__stack_chk_fail')


def linked_calls(original, linked, name, region):
    def rows(image):
        import tempfile
        with tempfile.TemporaryDirectory() as path:
            listing = run(['objdump', '-w', '-d', image.path.resolve()], path, 'decode')
            return instructions(image, name, listing.stdout)

    base, size, *_ = linked.symbol(name)
    if not base <= region['start'] < region['end'] <= base + size:
        return False
    left, right = rows(original), rows(linked)
    if len(left) != len(right):
        return False
    for (pc, a), (other, b) in zip(left, right):
        if a == b and not (len(a) == 5 and a[0] == 0xe8):
            continue
        if other < region['end'] and other + len(b) > region['start']:
            return False
        binding = _x86_call(original, pc, a)
        if not binding or binding != _x86_call(linked, other, b):
            return False
    return True


def _signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) else value


def _rv_call(image, pc, after, pos):
    hi, lo = unpack_from('<II', after, pos)
    if hi & 0xfff != 0x97 or lo & 0xfffff != 0x80e7:
        return False
    dest = pc + _signed(hi & ~4095, 32) + _signed(lo >> 20, 12)
    stub = _stub(image, dest, 16)
    if not stub:
        return False
    upper, load, jump, _ = unpack_from('<IIII', stub)
    # AUIPC t3; LD t3,offset(t3); JALR t1,t3
    if upper & 0xfff != 0xe17 or load & 0xfffff != 0xe3e03 or jump != 0xe0367:
        return False
    slot = dest + _signed(upper & ~4095, 32) + _signed(load >> 20, 12)
    return bool(_binding(image, slot, 5, '__stack_chk_fail'))


def _boundaries(code):
    pos = 0
    result = set()
    while pos < len(code):
        result.add(pos)
        pos += 4 if code[pos] & 3 == 3 else 2
    return result if pos == len(code) else set()


def rv_object(original, linked, name, region):
    """Check unrelaxed RV64 code. Accept only resolved guard edits and fixed local branches."""
    start, size, index, _ = original.symbol(name)
    base = linked.symbol(name)[0]
    before, after = original.code(name), linked.code(name)
    if len(after) != size or not base <= region['start'] < region['end'] <= base + size:
        return False
    elf = _elf(original)
    sites = {}
    relax = set()
    boundaries = _boundaries(before)
    for section in elf.iter_sections():
        if section['sh_info'] != index or section['sh_type'] not in ('SHT_REL', 'SHT_RELA'):
            continue
        table = elf.get_section(section['sh_link'])
        if section['sh_type'] != 'SHT_RELA' or table['sh_type'] != 'SHT_SYMTAB':
            return False
        for r in section.iter_relocations():
            pos = r['r_offset'] - start
            kind, idx = r['r_info_type'], r['r_info_sym']
            if pos >= size or pos < 0:
                continue
            if pos not in boundaries or r['r_addend']:
                return False
            if kind == 51:  # RELAX is a hint, never an independent byte edit
                if idx or pos in relax:
                    return False
                relax.add(pos)
                continue
            if pos in sites or not 0 < idx < table.num_symbols():
                return False
            sites[pos] = kind, table.get_symbol(idx)
    if not relax <= {p for p, (k, _) in sites.items() if k in (18, 19, 26, 27)}:
        return False

    expected = bytearray(before)
    pending = set()
    last = 0
    for pos, (kind, sym) in sorted(sites.items()):
        end = pos + (8 if kind in (18, 19) else 4)
        if pos < last or end > size:
            return False
        last = end
        word = unpack_from('<I', before, pos)[0]
        if kind == 16:  # assembler already encoded a local B immediate
            delta = ((word >> 31) << 12 | ((word >> 7) & 1) << 11
                     | ((word >> 25) & 63) << 5 | ((word >> 8) & 15) << 1)
            target = pos + _signed(delta, 13)
            if (word & 127 != 0x63 or sym['st_shndx'] != index or target not in boundaries
                    or sym['st_value'] != start + target or sym['st_info']['bind'] != 'STB_LOCAL'):
                return False
            continue
        if (base + pos < region['end'] and base + end > region['start']
                or sym['st_shndx'] != 'SHN_UNDEF' or sym['st_info']['bind'] != 'STB_GLOBAL'
                or sym['st_value'] or sym['st_size'] or sym['st_other']['visibility'] != 'STV_DEFAULT'):
            return False
        if kind in (18, 19):
            if (sym.name != '__stack_chk_fail' or before[pos:end] != bytes.fromhex('97000000e7800000')
                    or not _rv_call(linked, base + pos, after, pos)):
                return False
            expected[pos:end] = after[pos:end]
        elif kind in (26, 27):
            address = linked.symbol('__stack_chk_guard')[0]
            if (sym.name != '__stack_chk_guard' or not 0 < address < 0x7ffff800
                    or not _binding(linked, address, 4, sym.name)):
                return False
            if kind == 26:
                reg = word >> 7
                if word & 127 != 0x37 or not 0 < reg < 32 or reg in pending:
                    return False
                pending.add(reg)
                word |= (address + 0x800) & ~4095
            else:
                reg = word >> 15
                if word & 0x707f != 0x3003 or reg not in pending:
                    return False
                pending.remove(reg)
                word |= (address & 4095) << 20
            pack_into('<I', expected, pos, word)
        else:
            return False
    return not pending and expected == after
