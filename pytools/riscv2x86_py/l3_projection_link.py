"""Prove linker edits to stack protector sequences outside the observed subject."""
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


def _static_definition(image, name, address, function):
    """Only an unambiguous definition in a static, loaded RV64 image is usable."""
    if image.machine != 243 or image.type != 2:
        return False
    elf = _elf(image)
    segments = list(elf.iter_segments())
    if any(s['p_type'] in ('PT_DYNAMIC', 'PT_INTERP') for s in segments):
        return False
    records = image.symbols.get(name, ())
    if len(records) != 1 or records[0]['binding'] not in (1, 2):
        return False
    value, size, index, kind = records[0]['symbol']
    if (value != address or not size or kind != (2 if function else 1)
            or (not function and (size != 8 or address % 8))
            or (function and address % 2)):
        return False
    section = image.sections[index]
    if (not section[2] & 2 or bool(section[2] & 4) != function
            or section[1] not in ((1,) if function else (1, 8))
            or not section[3] <= value < value + size <= section[3] + section[5]):
        return False
    loads = [s for s in segments if s['p_type'] == 'PT_LOAD'
             and s['p_vaddr'] <= value < value + size <= s['p_vaddr'] + s['p_memsz']]
    if len(loads) != 1:
        return False
    seg = loads[0]
    if not seg['p_flags'] & 4 or bool(seg['p_flags'] & 1) != function:
        return False
    offset = value - seg['p_vaddr']
    if section[1] == 8:
        return offset >= seg['p_filesz']
    return (offset + size <= seg['p_filesz'] and
            seg['p_offset'] + offset == section[4] + value - section[3])


def _preserves(raw, reg):
    """Conservative integer write set between a guard LUI and its LD users."""
    w = int.from_bytes(raw, 'little')
    rd = (w >> 7) & 31
    if len(raw) == 4:
        op = w & 127
        if op == 0x23:  # store
            return True
        return op in (3, 0x13, 0x1b, 0x17, 0x2f, 0x33, 0x37, 0x3b) and rd != reg
    q, f = w & 3, w >> 13
    if q == 0:
        return f in (6, 7) or (f in (0, 2, 3) and 8 + ((w >> 2) & 7) != reg)
    if q == 1:
        return (f < 4 and rd != reg) or (f == 4 and 8 + (rd & 7) != reg)
    if q == 2:
        return f in (6, 7) or (rd != reg and
                                (f in (0, 2, 3) or (f == 4 and (w >> 2) & 31)))
    return False


def _local_branch(code, pos, width, sym, index, start, boundaries):
    from .lrsc_sequence import branch_displacement
    word = int.from_bytes(code[pos:pos+width], 'little')
    if width == 2:
        if word & 3 != 1 or word >> 13 not in (6, 7):
            return None
    elif word & 127 != 0x63 or (word >> 12) & 7 in (2, 3):
        return None
    target = pos + branch_displacement(word, width)
    if (sym['st_shndx'] != index or target not in boundaries
            or sym['st_value'] != start + target or sym['st_info']['bind'] != 'STB_LOCAL'):
        return None
    return target


def _rv_call(image, pc, after, pos):
    hi, lo = unpack_from('<II', after, pos)
    if hi & 0xfff != 0x97 or lo & 0xfffff != 0x80e7:
        return False
    dest = pc + _signed(hi & ~4095, 32) + _signed(lo >> 20, 12)
    stub = _stub(image, dest, 16)
    if not stub:
        return _static_definition(image, "__stack_chk_fail", dest, True)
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
        if code[pos] & 31 == 31:
            return set()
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
    if not boundaries or region['start'] - base not in boundaries or region['end'] - base not in boundaries | {size}:
        return False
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
    # Track each address definition until overwritten. Only proven local
    # backward retry edges may cross a live definition.
    live = {}
    # Expire a definition after its final relocated load. A later definition
    # must never justify an earlier load, even if the register number matches.
    last_use = {}
    following = {}
    for offset, (kind, _) in sorted(sites.items(), reverse=True):
        if kind in (26, 27):
            if offset + 4 > size:
                return False
            word = unpack_from('<I', before, offset)[0]
            if kind == 27:
                following.setdefault((word >> 15) & 31, offset)
            else:
                last_use[offset] = following.pop((word >> 7) & 31, None)
    if following or None in last_use.values():
        return False
    last = 0
    for pos in sorted(boundaries):
        if pos < last:
            if pos in sites:
                return False
            continue
        width = 4 if before[pos] & 3 == 3 else 2
        if pos not in sites:
            for reg in tuple(live):
                if not _preserves(before[pos:pos+width], reg):
                    return False
            continue
        kind, sym = sites[pos]
        end = pos + (8 if kind in (18, 19) else width)
        if end > size or width != (2 if kind == 44 else 4):
            return False
        last = end
        if kind in (16, 44):
            target = _local_branch(before, pos, width, sym, index, start, boundaries)
            if target is None:
                return False
            if live:
                if any(not (definition < target < pos) for definition in live.values()):
                    return False
                if not region['start'] <= base + target < base + end <= region['end']:
                    return False
                from .lrsc_sequence import candidate
                try:
                    candidate(before[target:end], base_address=base+target)
                except ValueError:
                    return False
            continue
        word = unpack_from('<I', before, pos)[0]
        if (base + pos < region['end'] and base + end > region['start']
                or sym['st_shndx'] != 'SHN_UNDEF' or sym['st_info']['bind'] != 'STB_GLOBAL'
                or sym['st_value'] or sym['st_size'] or sym['st_other']['visibility'] != 'STV_DEFAULT'):
            return False
        if kind in (18, 19):
            if (live or sym.name != '__stack_chk_fail' or before[pos:end] != bytes.fromhex('97000000e7800000')
                    or not _rv_call(linked, base + pos, after, pos)):
                return False
            expected[pos:end] = after[pos:end]
        elif kind in (26, 27):
            if sym.name != '__stack_chk_guard':
                return False
            address = linked.symbol(sym.name)[0]
            if (not 0 < address < 0x7ffff800
                    or not (_binding(linked, address, 4, sym.name)
                            or _static_definition(linked, sym.name, address, False))):
                return False
            if kind == 26:
                reg = word >> 7
                if word & 127 != 0x37 or not 0 < reg < 32 or reg in live:
                    return False
                live[reg] = pos
                word |= (address + 0x800) & ~4095
            else:
                reg = word >> 15
                if word & 0x707f != 0x3003 or reg not in live:
                    return False
                rd = (word >> 7) & 31
                if rd in live and rd != reg:
                    return False
                if last_use[live[reg]] == pos:
                    del live[reg]
                elif rd == reg:
                    return False
                word |= (address & 4095) << 20
            pack_into('<I', expected, pos, word)
        else:
            return False
    return not live and expected == after
