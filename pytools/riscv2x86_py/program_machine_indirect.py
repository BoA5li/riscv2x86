"""Bounded finite-value control targets over the ORIGINAL structured P-code.

Unknown is top. All conditional paths remain possible. Only byte-bound,
nonwritable mapped-image loads may contribute values. Names, mutable memory,
unapplied relocations and external targets grant no executable edges.
"""
from collections import deque
from itertools import product

from .program_machine_cfg import _key, _signed
from .verification_session import measured

MAX_VALUES = 64
MAX_STEPS = 200000
MAX_ROUNDS = 16
_IMAGE_AVAILABLE = ('image-memory', 0, 0)


def _value(var, state):
    if var.get('space') == 'const' and type(var.get('offset')) is int and 0 < var.get('size', 0) <= 8:
        return frozenset([var['offset'] & ((1 << (8 * var['size'])) - 1)])
    return state.get(_key(var))


def _calculate(code, args, vals, width):
    """Exact finite operations; any exceptional tuple makes the whole result top."""
    mask = (1 << (width * 8)) - 1
    unary = {'INT_ZEXT', 'INT_SEXT', 'INT_NEGATE', 'INT_2COMP', 'BOOL_NEGATE', 'POPCOUNT'}
    binary = {'INT_ADD', 'INT_SUB', 'INT_MULT', 'INT_AND', 'INT_OR', 'INT_XOR',
              'INT_LEFT', 'INT_RIGHT', 'INT_SRIGHT', 'INT_DIV', 'INT_SDIV',
              'INT_REM', 'INT_SREM', 'INT_EQUAL', 'INT_NOTEQUAL', 'INT_LESS',
              'INT_LESSEQUAL', 'INT_SLESS', 'INT_SLESSEQUAL', 'PIECE', 'SUBPIECE',
              'BOOL_AND', 'BOOL_OR', 'BOOL_XOR'}
    if code == 'COPY' and len(vals) == 1 and args[0].get('size') == width:
        return vals[0]
    if code in unary and len(vals) == 1 and vals[0] is not None:
        def run(n):
            if code == 'INT_SEXT': return _signed(n, args[0]['size'] * 8)
            if code == 'INT_NEGATE': return ~n
            if code == 'INT_2COMP': return -n
            if code == 'BOOL_NEGATE': return int(not n)
            if code == 'POPCOUNT': return bin(n).count('1')
            return n
        return frozenset(run(n) & mask for n in vals[0])
    if code not in binary or len(vals) != 2:
        return None
    if all(v is not None for v in vals) and len(vals[0]) * len(vals[1]) <= MAX_VALUES * MAX_VALUES:
        bits = args[0]['size'] * 8
        def run(a, b):
            if code == 'INT_ADD': return a + b
            if code == 'INT_SUB': return a - b
            if code == 'INT_MULT': return a * b
            if code == 'INT_AND': return a & b
            if code == 'INT_OR': return a | b
            if code == 'INT_XOR': return a ^ b
            if code == 'INT_LEFT': return a << b if b < bits else 0
            if code == 'INT_RIGHT': return a >> b if b < bits else 0
            if code == 'INT_SRIGHT': return _signed(a, bits) >> min(b, bits)
            if code == 'INT_DIV': return a // b if b else None
            if code == 'INT_REM': return a % b if b else None
            if code in ('INT_SDIV', 'INT_SREM'):
                x, y = _signed(a, bits), _signed(b, args[1]['size'] * 8)
                if not y or x == -(1 << (bits - 1)) and y == -1: return None
                quotient = (abs(x) // abs(y)) * (-1 if (x < 0) != (y < 0) else 1)
                return quotient if code == 'INT_SDIV' else x - quotient * y
            if code == 'INT_EQUAL': return int(a == b)
            if code == 'INT_NOTEQUAL': return int(a != b)
            if code == 'INT_LESS': return int(a < b)
            if code == 'INT_LESSEQUAL': return int(a <= b)
            if code == 'INT_SLESS': return int(_signed(a, bits) < _signed(b, args[1]['size'] * 8))
            if code == 'INT_SLESSEQUAL': return int(_signed(a, bits) <= _signed(b, args[1]['size'] * 8))
            if code == 'PIECE':
                return ((a << (args[1]['size'] * 8)) | b) if args[0]['size'] + args[1]['size'] == width else None
            if code == 'SUBPIECE':
                return a >> (8 * b) if b + width <= args[0]['size'] else None
            if code == 'BOOL_AND': return int(bool(a) and bool(b))
            if code == 'BOOL_OR': return int(bool(a) or bool(b))
            if code == 'BOOL_XOR': return int(bool(a) != bool(b))
            return None
        result = set()
        for a, b in product(*vals):
            value = run(a, b)
            if value is None: return None
            result.add(value & mask)
            if len(result) > MAX_VALUES: return None
        return frozenset(result)
    if code == 'INT_AND':
        known = next((v for v in vals if v is not None and len(v) == 1), None)
        if known is not None:
            n = next(iter(known)) & mask
            bits = [1 << i for i in range(width * 8) if n & (1 << i)]
            if len(bits) <= 6:
                numbers = {0}
                for bit in bits: numbers |= {v | bit for v in numbers}
                return frozenset(numbers) if len(numbers) <= MAX_VALUES else None
    # For unsigned x % d, every normal result lies in [0,d). Zero, negative
    # signed remainders and unbounded divisors must not acquire this fact.
    if code == 'INT_REM' and vals[0] is None and vals[1] is not None:
        divisors = vals[1]
        if divisors and all(0 < n <= MAX_VALUES for n in divisors):
            numbers = frozenset(range(max(divisors)))
            return numbers if len(numbers) <= MAX_VALUES else None
    return None


def _step(op, state, image=None):
    if op['opcode'] in ('CALL', 'CALLIND', 'CALLOTHER'):
        return {}
    result = dict(state); out = op.get('output'); key = _key(out)
    if key is None:
        return result
    for old in list(result):
        if old[0] == key[0] and old[1] < key[1] + key[2] and key[1] < old[1] + old[2]:
            del result[old]
    args = op.get('inputs', []); vals = [_value(v, state) for v in args]
    width = key[2]
    if width > 8:
        return result
    value = None
    if (op['opcode'] == 'LOAD' and image is not None and _IMAGE_AVAILABLE in state
            and len(args) == 2 and args[0].get('addressSpace') == 'ram' and vals[1] is not None):
        from .program_machine_image import MappedImage
        if not isinstance(image, MappedImage):
            raise ValueError('MACHINE_MAPPED_IMAGE_PRODUCER_REQUIRED')
        values = [image.read(address, width) for address in sorted(vals[1])]
        if values and all(n is not None for n in values):
            value = frozenset(values)
    else:
        value = _calculate(op['opcode'], args, vals, width)
    if value is not None and len(value) <= MAX_VALUES:
        result[key] = value
    return result


def _dependencies(nodes, edges, node, operand, limit=128):
    """Bounded backward reaching definitions; diagnostic, never target authority."""
    reverse = {n: [] for n in nodes}
    for source, rows in edges.items():
        for target, _ in rows: reverse[target].append(source)
    initial = _key(operand)
    if initial is None:
        return {'definitions': [], 'entryInputs': [], 'complete': False}
    pending = [(p, initial) for p in reverse[node]]
    entry = set()
    if not pending: entry.add(initial)
    seen = set(); definitions = {}; exhausted = False
    while pending:
        current, needed = pending.pop()
        if (current, needed) in seen: continue
        if len(seen) >= limit: exhausted = True; break
        seen.add((current, needed)); op = nodes[current]; out = _key(op.get('output'))
        predecessors = reverse[current]
        clobber = op['opcode'] in ('CALL', 'CALLIND', 'CALLOTHER')
        overlaps = out is not None and out[0] == needed[0] and out[1] < needed[1] + needed[2] and needed[1] < out[1] + out[2]
        if clobber or overlaps:
            reason = 'call-or-user-operation-clobber' if clobber else 'partial-overlapping-write' if out != needed else 'reaching-definition'
            definitions[current] = {'node': list(current), 'operation': op, 'disposition': reason}
            if clobber or out != needed: continue
            for var in op.get('inputs', []):
                key = _key(var) if isinstance(var, dict) else None
                if key is None: continue
                if predecessors: pending.extend((p, key) for p in predecessors)
                else: entry.add(key)
        elif predecessors:
            pending.extend((p, needed) for p in predecessors)
        else:
            entry.add(needed)
    return {'definitions': [definitions[n] for n in sorted(definitions)],
            'entryInputs': [{'space': k[0], 'offset': k[1], 'size': k[2]} for k in sorted(entry)],
            'complete': not exhausted, 'visitedPairs': len(seen), 'pairBudget': limit,
            'scope': 'backward-dependency-diagnostic-not-a-value-or-memory-proof'}


@measured('program_machine_indirect.resolve')
def resolve(nodes, starts, edges, entry, image_bytes=None):
    """Add monotone overapproximating edges, then check the final target sets.

    A newly discovered path may destroy a constant. Such a site remains
    unresolved even though its earlier candidate edges are retained.
    """
    indirect = [n for n, op in nodes.items() if op['opcode'] == 'BRANCHIND']
    if not indirect or entry is None:
        return []
    image = None
    if image_bytes is not None:
        if type(image_bytes) is not bytes:
            raise ValueError('MACHINE_IMAGE_BYTES_REQUIRED')
        from .program_machine_image import produce
        image = produce(image_bytes)
    steps = 0; converged = False; incoming = {}
    for _ in range(MAX_ROUNDS):
        incoming = {entry: {_IMAGE_AVAILABLE: frozenset([1])} if image is not None else {}}
        queue = deque([entry]); queued = {entry}
        while queue and steps < MAX_STEPS:
            node = queue.popleft(); queued.remove(node); steps += 1
            state = _step(nodes[node], incoming[node], image)
            for target, _ in edges[node]:
                new = {k: v for k, v in state.items() if target[0] == node[0] or k[0] != 'unique'}
                if target in incoming:
                    old = incoming[target]
                    new = {k: v | old[k] for k, v in new.items() if k in old and len(v | old[k]) <= MAX_VALUES}
                    if new == old: continue
                incoming[target] = new
                if target not in queued: queue.append(target); queued.add(target)
        if queue: break
        added = False
        for node in indirect:
            args = nodes[node].get('inputs', [])
            values = _value(args[0], incoming[node]) if node in incoming and len(args) == 1 else None
            if values is None or not values or any(v not in starts for v in values): continue
            for v in sorted(values):
                edge = (starts[v], 'bounded-indirect')
                if edge not in edges[node]: edges[node].append(edge); added = True
        if not added:
            converged = True; break
    rows = []
    for node in indirect:
        args = nodes[node].get('inputs', [])
        values = _value(args[0], incoming[node]) if node in incoming and len(args) == 1 else None
        good = bool(converged and values and all(v in starts for v in values))
        rows.append({'node': list(node), 'reachableInValueAnalysis': node in incoming,
                     'targetAddresses': sorted(values) if values is not None else None,
                     'imageReadEvidence': [image.reads[k] for k in sorted(image.reads)] if image is not None else [],
                     'imageMemoryReason': image.memory_reason if image is not None else '',
                     'imageReadRejections': [image.denied[k] for k in sorted(image.denied)] if image is not None else [],
                     'recordedReadonlyImageAssumptionRequired': bool(image and image.reads),
                     'valueDependencies': _dependencies(nodes, edges, node, args[0]) if not good and args else None,
                     'allTargetsInternalInstructionBoundaries': good,
                     'reasonCode': '' if good else 'MACHINE_INDIRECT_VALUE_OR_INTERNAL_BOUNDARY_UNPROVEN'
                         if converged else 'MACHINE_INDIRECT_DATAFLOW_BUDGET_EXCEEDED',
                     'scope': 'finite-normal-control-targets-not-call-binding-memory-or-runtime-coverage'})
    return rows
