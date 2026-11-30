"""Bounded finite-value control targets over the ORIGINAL structured P-code.

Unknown is top. All conditional paths remain possible. No memory values,
function-name hints, or external targets are admitted as executable edges.
"""
from collections import deque
from itertools import product

from .program_machine_cfg import _key, _signed

MAX_VALUES = 64
MAX_STEPS = 200000
MAX_ROUNDS = 16


def _value(var, state):
    if var.get('space') == 'const' and type(var.get('offset')) is int and 0 < var.get('size', 0) <= 8:
        return frozenset([var['offset'] & ((1 << (8 * var['size'])) - 1)])
    return state.get(_key(var))


def _step(op, state):
    if op['opcode'] in ('CALL', 'CALLIND', 'CALLOTHER'):
        return {}
    result = dict(state); out = op.get('output'); key = _key(out)
    if key is None:
        return result
    for old in list(result):
        if old[0] == key[0] and old[1] < key[1] + key[2] and key[1] < old[1] + old[2]:
            del result[old]
    args = op.get('inputs', []); vals = [_value(v, state) for v in args]
    width = key[2]; mask = (1 << (width * 8)) - 1; code = op['opcode']; value = None
    if width > 8:
        return result
    if code == 'COPY' and len(vals) == 1 and args[0].get('size') == width:
        value = vals[0]
    elif code in ('INT_ZEXT', 'INT_SEXT', 'INT_NEGATE', 'INT_2COMP') and len(vals) == 1 and vals[0] is not None:
        def unary(n):
            if code == 'INT_SEXT': return _signed(n, args[0]['size'] * 8)
            if code == 'INT_NEGATE': return ~n
            if code == 'INT_2COMP': return -n
            return n
        value = frozenset(unary(n) & mask for n in vals[0])
    elif code in ('INT_ADD', 'INT_SUB', 'INT_MULT', 'INT_AND', 'INT_OR', 'INT_XOR', 'INT_LEFT', 'INT_RIGHT') and len(vals) == 2:
        if all(v is not None for v in vals) and len(vals[0]) * len(vals[1]) <= MAX_VALUES * MAX_VALUES:
            def evaluate(a, b):
                if code == 'INT_ADD': return a + b
                if code == 'INT_SUB': return a - b
                if code == 'INT_MULT': return a * b
                if code == 'INT_AND': return a & b
                if code == 'INT_OR': return a | b
                if code == 'INT_XOR': return a ^ b
                if b >= args[0]['size'] * 8: return 0
                return a << b if code == 'INT_LEFT' else a >> b
            value = frozenset(evaluate(a, b) & mask for a, b in product(*vals))
        elif code == 'INT_AND':
            # Unknown & constant ranges over every submask; never choose just
            # a few observed indices or infer a source-level array bound.
            known = next((v for v in vals if v is not None and len(v) == 1), None)
            if known is not None:
                n = next(iter(known)) & mask
                bits = [1 << i for i in range(width * 8) if n & (1 << i)]
                if len(bits) <= 6:
                    numbers = {0}
                    for bit in bits: numbers |= {v | bit for v in numbers}
                    value = frozenset(numbers)
    if value is not None and len(value) <= MAX_VALUES:
        result[key] = value
    return result


def resolve(nodes, starts, edges, entry):
    """Add monotone overapproximating edges, then check the final target sets.

    A newly discovered path may destroy a constant. Such a site remains
    unresolved even though its earlier candidate edges are retained.
    """
    indirect = [n for n, op in nodes.items() if op['opcode'] == 'BRANCHIND']
    if not indirect or entry is None:
        return []
    steps = 0; converged = False; incoming = {}
    for _ in range(MAX_ROUNDS):
        incoming = {entry: {}}; queue = deque([entry]); queued = {entry}
        while queue and steps < MAX_STEPS:
            node = queue.popleft(); queued.remove(node); steps += 1
            state = _step(nodes[node], incoming[node])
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
                     'allTargetsInternalInstructionBoundaries': good,
                     'reasonCode': '' if good else 'MACHINE_INDIRECT_VALUE_OR_INTERNAL_BOUNDARY_UNPROVEN'
                         if converged else 'MACHINE_INDIRECT_DATAFLOW_BUDGET_EXCEEDED',
                     'scope': 'finite-normal-control-targets-not-call-binding-memory-or-runtime-coverage'})
    return rows
