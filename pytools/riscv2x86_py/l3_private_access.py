"""Prove SP-relative RV64 accesses inside an already bounded private frame."""


def check(ok, code):
    if not ok:
        raise ValueError('L3_REGION_PRIVATE_' + code)


def sp_delta(raw):
    w = int.from_bytes(raw, 'little')
    if len(raw) == 4 and w & 0xfffff == 0x10113:
        return int.from_bytes(raw, 'little', signed=True) >> 20
    if len(raw) == 2:
        if w & 0xef83 == 0x0101:
            return ((w >> 2) & 31) - ((w >> 12) & 1)*32
        if w & 0xef83 == 0x6101:
            return (((w >> 6 & 1)<<4) | ((w >> 2 & 1)<<5) |
                    ((w >> 5 & 1)<<6) | ((w >> 3 & 3)<<7)) - (w >> 12 & 1)*512
    raise ValueError('L3_REGION_SP_ADJUSTMENT')


def access(raw):
    """Return kind, base register, signed displacement, byte width and data register."""
    w = int.from_bytes(raw, 'little')
    if len(raw) == 4:
        load = w & 127 == 3
        f = (w >> 12) & 7
        check((load or w & 127 == 35) and f in (2, 3), 'MEMORY')
        imm = w >> 20 if load else ((w >> 25) << 5) | ((w >> 7) & 31)
        return ('load' if load else 'store', (w >> 15) & 31, (imm ^ 2048)-2048,
                1 << f, (w >> (7 if load else 20)) & 31)
    check(len(raw) == 2 and w & 3 in (0, 2) and w >> 13 in (2, 3, 6, 7), 'COMPRESSED')
    load = w >> 13 < 4
    wide = bool(w & 0x2000)
    if w & 3 == 0:
        base = 8 + ((w >> 7) & 7)
        reg = 8 + ((w >> 2) & 7)
        imm = ((w >> 10) & 7) << 3
        imm |= ((w >> 5) & 3) << 6 if wide else ((w >> 6) & 1) << 2 | ((w >> 5) & 1) << 6
    else:
        base = 2
        reg = (w >> (7 if load else 2)) & 31
        if load:
            imm = ((w >> 12) & 1) << 5
            imm |= (((w >> 5) & 3) << 3 | ((w >> 2) & 7) << 6 if wide else
                    ((w >> 4) & 7) << 2 | ((w >> 2) & 3) << 6)
        else:
            imm = (((w >> 10) & 7) << 3 | ((w >> 7) & 7) << 6 if wide else
                   ((w >> 9) & 15) << 2 | ((w >> 7) & 3) << 6)
    return 'load' if load else 'store', base, imm, 8 if wide else 4, reg


def verify(block, projection):
    size = projection['objectBytes']
    check(len(block) >= 4 and sp_delta(block[0]) == -size and sp_delta(block[-1]) == size, 'SP')
    addresses = {2: 0}
    used = set()
    index = 0
    for raw in block[1:-1]:
        w = int.from_bytes(raw, 'little')
        if len(raw) == 2 and w & 0xe003 == 0:  # C.ADDI4SPN
            rd = 8 + ((w >> 2) & 7)
            delta = (((w >> 7) & 15) << 6 | ((w >> 11) & 3) << 4 |
                     ((w >> 5) & 1) << 3 | ((w >> 6) & 1) << 2)
            check(delta > 0, 'RESERVED')
        elif len(raw) == 4 and w & 0xff07f == 0x10013:  # ADDI rd,sp,imm
            rd = (w >> 7) & 31
            delta = int.from_bytes(raw, 'little', signed=True) >> 20
        else:
            kind, base, disp, width, reg = access(raw)
            check(index < 2 and base in addresses and reg not in addresses and reg != 0, 'BASE')
            event = projection['accesses'][index]
            offset = addresses[base] + disp
            check(0 <= offset <= size-width and offset % width == 0 and
                  (kind, offset, width) == (event['kind'], event['offset'], event['widthBytes']), 'ACCESS')
            used.add(base)
            index += 1
            continue
        check(index == 0 and rd not in addresses and rd not in (0, 1, 3, 4)
              and 0 <= delta < size, 'ADDRESS')
        addresses[rd] = delta
    check(index == 2 and set(addresses) <= used | {2}, 'SEQUENCE')
