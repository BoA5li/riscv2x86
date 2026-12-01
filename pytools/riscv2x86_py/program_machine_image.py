"""Byte-bound mapped-image facts, not a live loader or an object-access proof."""
import hashlib
import struct

from . import native_captured_deployment as d

MAX_READ_BYTES = 4096
_TOKEN = object()


class MappedImage:
    def __init__(self, raw, *, _token=None):
        if _token is not _TOKEN:
            raise ValueError('MACHINE_MAPPED_IMAGE_PRODUCER_REQUIRED')
        self.raw = bytes(raw)
        self.elf = d.parse(self.raw, readonly=True)
        if self.elf['elfType'] not in (2, 3) or self.elf['machine'] not in (62, 243):
            raise ValueError('MACHINE_MAPPED_IMAGE_LINKED_ISA_REQUIRED')
        self.digest = 'sha256:' + hashlib.sha256(self.raw).hexdigest()
        shoff = struct.unpack_from('<Q', self.raw, 40)[0]
        stride, count = struct.unpack_from('<HH', self.raw, 58)
        self.sections = [struct.unpack_from('<IIQQQQIIQQ', self.raw, shoff + stride * i) for i in range(count)]
        phoff = struct.unpack_from('<Q', self.raw, 32)[0]
        phstride, phcount = struct.unpack_from('<HH', self.raw, 54)
        self.segments = [(i, struct.unpack_from('<IIQQQQQQ', self.raw, phoff + phstride * i))
                         for i in range(phcount)]
        self.loads = [(i, s) for i, s in self.segments if s[0] == 1]
        for _, segment in self.loads:
            _, _, offset, address, _, filesz, memsz, align = segment
            if (address + memsz > 1 << 64 or align not in (0, 1) and
                    (align & (align - 1) or address % align != offset % align)):
                raise ValueError('MACHINE_LOAD_MAPPING_ALIGNMENT_OR_RANGE_INVALID')
        self.reads = {}
        self.denied = {}
        self.read_bytes = 0
        self.relocation_ranges = []
        self.memory_reason = ''
        if any(s[1] in (19, 0x60000001, 0x60000002) and s[2] & 2 for s in self.sections):
            self.memory_reason = 'MACHINE_PACKED_RELOCATION_SEMANTICS_REQUIRED'
        names_index = struct.unpack_from('<H', self.raw, 62)[0]
        strings = self.sections[names_index]
        table = self.raw[strings[4]:strings[4] + strings[5]]
        self.section_names = [table[s[0]:table.find(b'\0', s[0])].decode('utf-8') for s in self.sections]
        for s in self.sections:
            if s[1] == 6:
                for pos in range(s[4], s[4] + s[5], 16):
                    tag = struct.unpack_from('<q', self.raw, pos)[0]
                    if not tag: break
                    if tag in (35, 36, 37, 0x6000000f, 0x60000010, 0x60000011, 0x60000012):
                        self.memory_reason = 'MACHINE_PACKED_RELOCATION_SEMANTICS_REQUIRED'
        symbols = self.elf['staticSymbols'] + self.elf['dynamicSymbols']
        for r in self.elf['relocations']:
            targets = [s for n, s in zip(self.section_names, self.sections) if n == r['targetSection']]
            if targets and all(not s[2] & 2 for s in targets) and r['targetSection']:
                continue
            machine = self.elf['machine']; kind = r['type']
            widths = ({0: 0, 1: 8, 2: 4, 6: 8, 7: 8, 8: 8, 10: 4, 11: 4,
                       16: 8, 17: 8, 18: 8, 24: 8, 36: 16, 37: 8} if machine == 62 else
                      {0: 0, 1: 4, 2: 8, 3: 8, 5: 8, 6: 4, 7: 8, 8: 4, 9: 8, 10: 4, 11: 8})
            size = widths.get(kind)
            if kind == (5 if machine == 62 else 4):
                selected = [s for s in symbols if s['tableIndex'] == r['symbolTableIndex']
                            and s['entryIndex'] == r['symbolIndex']]
                size = selected[0]['size'] if len(selected) == 1 and selected[0]['size'] > 0 else None
            if size is None:
                self.memory_reason = 'MACHINE_RELOCATION_WRITE_RANGE_UNPROVEN'
            elif size:
                self.relocation_ranges.append((r['offset'], r['offset'] + size))

    def mapping(self, address, size, *, execute=False):
        if type(address) is not int or type(size) is not int or address < 0 or size <= 0 or address + size > 1 << 64:
            return None
        end = address + size
        sections = [(i, s) for i, s in enumerate(self.sections)
                    if s[1] == 1 and s[2] & 2 and s[3] <= address and end <= s[3] + s[5]]
        loads = [(i, s) for i, s in self.loads if s[3] <= address and end <= s[3] + s[5]]
        if len(sections) != 1 or len(loads) != 1:
            return None
        i, section = sections[0]; j, segment = loads[0]
        if any(k != i and s[2] & 2 and max(address, s[3]) < min(end, s[3] + s[5])
               for k, s in enumerate(self.sections)):
            return None
        offset = section[4] + address - section[3]
        if (offset != segment[2] + address - segment[3] or offset < 0 or offset + size > len(self.raw)
                or not segment[1] & 4):
            return None
        # A second overlapping mapping, including a writable alias in VA
        # coordinates, is not silently resolved by picking the first record.
        if any(k != j and max(address, s[3]) < min(end, s[3] + s[6]) for k, s in self.loads):
            return None
        if execute:
            if not section[2] & 4 or not segment[1] & 1 or section[2] & 1 or segment[1] & 2:
                return None
        elif section[2] & 1 or segment[1] & 2:
            return None
        if not execute and any(s[1] & 2 and max(offset, s[2]) < min(offset + size, s[2] + s[5])
                               for _, s in self.loads):
            return None
        return {'sectionIndex': i, 'segmentIndex': j, 'fileOffset': offset,
                'sectionFlags': section[2], 'segmentFlags': segment[1],
                'availableEnd': min(section[3] + section[5], segment[3] + segment[5])}

    def _deny(self, address, size, reason):
        if (address, size) not in self.denied and len(self.denied) < MAX_READ_BYTES:
            self.denied[address, size] = {'address': address, 'widthBytes': size, 'reasonCode': reason,
                                         'mappingAssessment': self.assess_mapping(address, size)}
        return None

    def assess_mapping(self, address, size):
        """Byte-bound diagnostic only; RELRO never authorizes a file read.

        Report every intersecting section/load rather than guessing which one
        the loader will choose. A post-loader protection event or a proved
        write-invariant is a separate producer, not inferred from PT_GNU_RELRO.
        """
        body = {'imageDigest': self.digest, 'address': address, 'widthBytes': size,
                'reasonCodes': [], 'sections': [], 'loads': [], 'relroRanges': [],
                'runtimeProtectionVerified': False,
                'scope': 'recorded-ELF-mapping-diagnostic-not-loader-or-memory-authority'}
        if (type(address) is not int or type(size) is not int or address < 0 or size <= 0
                or address + size > 1 << 64):
            body['reasonCodes'] = ['MACHINE_TABLE_ADDRESS_RANGE_INVALID']
            return body
        end = address + size
        sections = [(i, s) for i, s in enumerate(self.sections)
                    if s[2] & 2 and max(address, s[3]) < min(end, s[3] + s[5])]
        loads = [(i, s) for i, s in self.loads
                 if max(address, s[3]) < min(end, s[3] + s[6])]
        reasons = set()
        for i, s in sections:
            body['sections'].append({'index': i, 'name': self.section_names[i], 'type': s[1],
                'flags': s[2], 'addressRange': [s[3], s[3] + s[5]],
                'fileRange': [s[4], s[4] + s[5]], 'coversAccess': s[3] <= address and end <= s[3] + s[5]})
        for i, s in loads:
            body['loads'].append({'index': i, 'flags': s[1],
                'addressRange': [s[3], s[3] + s[6]], 'fileBackedAddressEnd': s[3] + s[5],
                'fileRange': [s[2], s[2] + s[5]],
                'coversFileBackedAccess': s[3] <= address and end <= s[3] + s[5]})
        if len(sections) != 1:
            reasons.add('MACHINE_TABLE_ALLOCATED_SECTION_UNIQUENESS_REQUIRED')
        if len(loads) != 1:
            reasons.add('MACHINE_TABLE_LOAD_MAPPING_UNIQUENESS_REQUIRED')
        valid_sections = [(i, s) for i, s in sections if s[1] == 1 and s[3] <= address and end <= s[3] + s[5]]
        valid_loads = [(i, s) for i, s in loads if s[3] <= address and end <= s[3] + s[5]]
        if not valid_sections: reasons.add('MACHINE_TABLE_PROGBITS_COVERAGE_REQUIRED')
        if not valid_loads: reasons.add('MACHINE_TABLE_FILE_BACKED_LOAD_COVERAGE_REQUIRED')
        if any(s[2] & 1 for _, s in sections): reasons.add('MACHINE_TABLE_SECTION_WRITABLE')
        if any(s[1] & 2 for _, s in loads): reasons.add('MACHINE_TABLE_LOAD_WRITABLE')
        if any(not s[1] & 4 for _, s in loads): reasons.add('MACHINE_TABLE_LOAD_READ_PERMISSION_REQUIRED')
        if len(valid_sections) == len(valid_loads) == 1:
            section = valid_sections[0][1]; segment = valid_loads[0][1]
            offset = section[4] + address - section[3]
            if offset != segment[2] + address - segment[3]:
                reasons.add('MACHINE_TABLE_FILE_OFFSET_CONGRUENCE_REQUIRED')
            if offset < 0 or offset + size > len(self.raw): reasons.add('MACHINE_TABLE_FILE_BYTES_REQUIRED')
            aliases = [i for i, s in self.loads if i != valid_loads[0][0] and s[1] & 2 and
                       max(offset, s[2]) < min(offset + size, s[2] + s[5])]
            if aliases: reasons.add('MACHINE_TABLE_WRITABLE_FILE_ALIAS')
            body['writableFileAliasLoadIndices'] = aliases
        for i, s in self.segments:
            if s[0] == 0x6474e552 and max(address, s[3]) < min(end, s[3] + s[6]):
                body['relroRanges'].append({'segmentIndex': i, 'addressRange': [s[3], s[3] + s[6]],
                                           'coversAccess': s[3] <= address and end <= s[3] + s[6]})
        body['relocationWriteRanges'] = [[a, b] for a, b in self.relocation_ranges
                                        if max(address, a) < min(end, b)]
        if body['relocationWriteRanges']: reasons.add('MACHINE_TABLE_RELOCATION_OVERLAP')
        if self.memory_reason: reasons.add(self.memory_reason)
        body['reasonCodes'] = sorted(reasons)
        return body

    def read(self, address, size):
        if not 0 < size <= 8 or self.memory_reason:
            return self._deny(address, size, self.memory_reason or 'MACHINE_TABLE_LOAD_WIDTH_UNSUPPORTED')
        key = (address, size)
        if key in self.reads:
            return self.reads[key]['value']
        mapping = self.mapping(address, size)
        if mapping is None:
            return self._deny(address, size, 'MACHINE_TABLE_READONLY_UNAMBIGUOUS_MAPPING_REQUIRED')
        if any(max(address, begin) < min(address + size, end) for begin, end in self.relocation_ranges):
            return self._deny(address, size, 'MACHINE_TABLE_RELOCATION_OVERLAP')
        if self.read_bytes + size > MAX_READ_BYTES:
            return self._deny(address, size, 'MACHINE_TABLE_READ_BUDGET_EXCEEDED')
        offset = mapping['fileOffset']; raw = self.raw[offset:offset + size]
        value = int.from_bytes(raw, 'little')
        self.reads[key] = {'address': address, 'widthBytes': size, 'bytes': raw.hex(),
                          'value': value, 'mapping': mapping, 'imageDigest': self.digest,
                          'relocationOverlapChecked': True, 'runtimeMemoryVerified': False,
                          'scope': 'unchanged-recorded-readonly-image-model-not-natural-run-memory'}
        self.read_bytes += size
        return value

    def executable_limit(self, address):
        mapping = self.mapping(address, 1, execute=True)
        return mapping['availableEnd'] if mapping else None


def produce(raw):
    return MappedImage(raw, _token=_TOKEN)
