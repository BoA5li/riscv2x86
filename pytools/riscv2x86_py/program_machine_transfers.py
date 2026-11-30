"""Byte-bound static transfer identities, never runtime binding or call effects.

Use the original ELF parser and SLEIGH semantics. A bounded straight-line
trampoline must load its indirect target from an exact dynamic JUMP_SLOT.
Neither symbol spellings nor current GOT contents imply callee behavior.
"""
import struct
import hashlib

MAX_STUB_INSTRUCTIONS = 8


def executable_window(raw, address):
    """Require one unambiguous executable, file-backed section mapping."""
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    stride, count = struct.unpack_from('<HH', raw, 58)
    matches = []
    for index in range(count):
        _, kind, flags, base, offset, size, *_ = struct.unpack_from(
            '<IIQQQQIIQQ', raw, shoff + index * stride)
        if kind == 1 and flags & 4 and base <= address < base + size:
            start = offset + address - base
            if start < 0 or offset + size > len(raw):
                return None
            matches.append(raw[start:start + min(16, base + size - address)])
    return matches[0] if len(matches) == 1 else None


def _slot_mapped(raw, address):
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    stride, count = struct.unpack_from('<HH', raw, 58)
    matches = 0
    for index in range(count):
        _, kind, flags, base, off, size, *_ = struct.unpack_from('<IIQQQQIIQQ', raw, shoff + stride * index)
        if kind == 1 and flags & 2 and not flags & 4 and base <= address and address + 8 <= base + size:
            if off + size <= len(raw):
                matches += 1
    return matches == 1


def _key(v):
    return (v.space.name, v.offset, v.size)


def _trampoline(raw, elf, address, ctx):
    import pypcode
    state = {}; rows = []; pc = address

    def value(v):
        if v.space.name == 'const':
            return ('constant', v.offset & ((1 << (8 * v.size)) - 1))
        if v.space.name == 'ram':
            return ('slot', v.offset, (1 << 64) - 1)
        return state.get(_key(v))

    for _ in range(MAX_STUB_INSTRUCTIONS):
        window = executable_window(raw, pc)
        if not window:
            return None
        # Unique temporaries have only instruction-local lifetimes.
        state = {k: v for k, v in state.items() if k[0] != 'unique'}
        try:
            ops = list(ctx.translate(window, base_address=pc, max_instructions=1).ops)
        except (pypcode.BadDataError, pypcode.UnimplError, pypcode.LowlevelError):
            return None
        marks = [op for op in ops if op.opcode.name == 'IMARK']
        if (len(marks) != 1 or len(marks[0].inputs) != 1
                or marks[0].inputs[0].offset != pc):
            return None
        size = marks[0].inputs[0].size
        if not 0 < size <= min(len(window), 15 if elf['machine'] == 62 else 4):
            return None
        rows.append({'address': pc, 'bytes': window[:size].hex(), 'size': size})
        for op in ops:
            code = op.opcode.name
            if code == 'IMARK':
                continue
            args = list(op.inputs)
            if code in ('BRANCHIND', 'CALLIND'):
                target = value(args[0]) if len(args) == 1 else None
                if target is None or target[0] != 'slot':
                    return None
                if not _slot_mapped(raw, target[1]):
                    return None
                slots = [r for r in elf['relocations'] if r['offset'] == target[1]]
                if len(slots) != 1:
                    return None
                relocation = slots[0]
                if (relocation['type'] != {62: 7, 243: 5}[elf['machine']]
                        or relocation.get('addend', 0) != 0):
                    return None
                symbols = [s for s in elf['dynamicSymbols']
                           if s['entryIndex'] == relocation['symbolIndex']
                           and s['tableIndex'] == relocation['symbolTableIndex']
                           and s['name'] == relocation['symbol']]
                if len(symbols) != 1 or symbols[0]['type'] not in (0, 2):
                    return None
                return {'disposition': 'dynamic-jump-slot-trampoline',
                        'entryAddress': address, 'instructions': rows,
                        'slotAddress': target[1], 'relocation': relocation,
                        'targetAddressMask': target[2],
                        'symbol': symbols[0], 'staticTargetIdentityChecked': True,
                        'runtimeBindingVerified': False, 'calleeEffectsVerified': False,
                        'scope': 'decoded-trampoline-to-dynamic-relocation-not-runtime-selection-or-effects'}
            if code in ('BRANCH', 'CBRANCH', 'CALL', 'RETURN', 'STORE', 'CALLOTHER'):
                return None
            result = None
            vals = [value(v) for v in args]
            if code == 'COPY' and len(vals) == 1:
                result = vals[0]
            elif code == 'LOAD' and len(args) == 2:
                if (args[0].getSpaceFromConst().name == 'ram' and vals[1] is not None
                        and vals[1][0] == 'constant' and op.output is not None and op.output.size == 8):
                    result = ('slot', vals[1][1], (1 << 64) - 1)
            elif (code in ('INT_ADD', 'INT_SUB', 'INT_AND') and len(vals) == 2
                  and vals[0] is not None and vals[0][0] == 'slot'
                  and vals[1] is not None and vals[1][0] == 'constant'):
                if code in ('INT_ADD', 'INT_SUB') and vals[1][1] == 0:
                    result = vals[0]
                elif code == 'INT_AND' and elf['machine'] == 243 and vals[1][1] == (1 << 64) - 2:
                    result = ('slot', vals[0][1], vals[0][2] & vals[1][1])
            elif (code in ('INT_ADD', 'INT_SUB', 'INT_LEFT', 'INT_AND') and len(vals) == 2
                  and all(v is not None and v[0] == 'constant' for v in vals)):
                a, b = vals[0][1], vals[1][1]
                if code == 'INT_ADD': result = ('constant', a + b)
                elif code == 'INT_SUB': result = ('constant', a - b)
                elif code == 'INT_AND': result = ('constant', a & b)
                elif b < 64: result = ('constant', a << b)
            elif code == 'INT_NEGATE' and len(vals) == 1 and vals[0] is not None and vals[0][0] == 'constant':
                result = ('constant', ~vals[0][1])
            elif code not in ('INT_ZEXT', 'INT_SEXT'):
                # Unknown operations are not a recognized straight-line stub.
                return None
            elif len(vals) == 1 and vals[0] is not None and vals[0][0] == 'constant':
                a = vals[0][1]; bits = args[0].size * 8
                if code == 'INT_SEXT' and a & (1 << (bits - 1)): a -= 1 << bits
                result = ('constant', a)
            if op.output is not None:
                key = _key(op.output)
                for old in list(state):
                    if old[0] == key[0] and old[1] < key[1] + key[2] and key[1] < old[1] + old[2]:
                        del state[old]
                if result is not None:
                    if result[0] == 'constant':
                        result = ('constant', result[1] & ((1 << (op.output.size * 8)) - 1))
                    state[key] = result
        pc += size
    return None


def resolve(raw, elf, address, ctx):
    if executable_window(raw, address) is None:
        return {'disposition': 'external-target-unresolved', 'entryAddress': address,
                'staticTargetIdentityChecked': False, 'runtimeBindingVerified': False,
                'calleeEffectsVerified': False}
    stub = _trampoline(raw, elf, address, ctx)
    if stub is not None:
        return stub
    symbols = [s for s in elf['staticSymbols'] + elf['dynamicSymbols']
               if s['defined'] and s['type'] == 2 and s['value'] == address]
    return {'disposition': 'defined-function-entry' if symbols else 'external-target-unresolved',
            'entryAddress': address, 'symbols': symbols,
            'staticTargetIdentityChecked': bool(symbols), 'runtimeBindingVerified': False,
            'calleeEffectsVerified': False}


def catalogue(raw, elf, controls, start, end, ctx):
    addresses = sorted({op['inputs'][0]['offset'] for op in controls
                        if op['opcode'] in ('CALL', 'BRANCH', 'CBRANCH') and op['inputs']
                        and op['inputs'][0].get('space') == 'ram'
                        and not start <= op['inputs'][0]['offset'] < end})
    image_identity = 'sha256:' + hashlib.sha256(raw).hexdigest()
    return [dict(resolve(raw, elf, address, ctx), imageIdentity=image_identity)
            for address in addresses]
