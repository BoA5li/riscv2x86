"""Derived normal-machine-frame lemmas over ORIGINAL SLEIGH inventories.

No supplied contract booleans, ABI name guesses, or declaration-only noreturn
claims are admitted. Direct image calls can consume rederived child lemmas;
default-visible dynamic slots remain unbound. General memory effects, exception
semantics, argument domains and program acceptance are outside this lemma.
"""
from collections import deque
import hashlib

from .project_build_records import identity
from .verification_session import measured
from .program_machine_cfg import _key, _signed

MAX_FUNCTIONS = 64
MAX_DEPTH = 12
MAX_TOTAL_BYTES = 262144
MAX_STEPS = 200000
MAX_FRAME_SPAN = 1048576
MAX_WRITE_RANGES = 256
_TOKEN = object()


class DerivedContracts:
    """Internal capability: public JSON inputs cannot grant machine effects."""
    def __init__(self, calls, tails, exits, *, token=None, reached=(), memory_requirements=()):
        if token is not _TOKEN:
            raise ValueError('MACHINE_DERIVED_CONTRACT_PRODUCER_REQUIRED')
        self.calls, self.tails, self.exits = calls, tails, exits
        self.reached = frozenset(reached)
        self.memory_requirements = list(memory_requirements)


def register_model(ctx, machine):
    names = (['RAX', 'RBX', 'RCX', 'RDX', 'RSI', 'RDI', 'RBP', 'RSP', 'RIP'] +
             ['R' + str(i) for i in range(8, 16)] if machine == 62 else
             ['ra', 'sp', 'gp', 'tp'] + ['t' + str(i) for i in range(7)] +
             ['s' + str(i) for i in range(12)] + ['a' + str(i) for i in range(8)])
    saved = {'RBX', 'RBP', 'R12', 'R13', 'R14', 'R15'} if machine == 62 else {
        'gp', 'tp', *('s' + str(i) for i in range(12))}
    regs = []
    for name in names:
        v = getattr(ctx, 'registers', {}).get(name)
        if v is None:
            return None
        regs.append({'space': 'register', 'offset': v.offset, 'size': v.size,
                     'registerName': name, 'calleeSaved': name in saved})
    return {'registers': regs, 'stackName': 'RSP' if machine == 62 else 'sp',
            'returnName': 'RIP' if machine == 62 else 'ra'}


def _value(v, values):
    if not isinstance(v, dict):
        return None
    if v.get('space') == 'const' and type(v.get('offset')) is int and 0 < v.get('size', 0) <= 8:
        return ('constant', v['offset'] & ((1 << (v['size'] * 8)) - 1), v['size'])
    return values.get(_key(v))


def _put(values, key, value):
    if key is None:
        return
    for old in list(values):
        if old[0] == key[0] and old[1] < key[1] + key[2] and key[1] < old[1] + old[2]:
            del values[old]
    if value is not None:
        values[key] = value



def _control_memory(memory, saved):
    """Only return/SP/restoration tokens are protected by a frame premise.

    Ordinary constants and caller data are deliberately NOT preserved by an
    assumed separation. Their values must be killed after an unknown write.
    """
    def control(value):
        if value[0] in ('return', 'sp'):
            return True
        if value[0] == 'entry':
            return value[1] in saved
        if value[0] == 'entry-affine':
            return value[1][0] in saved
        return False
    return {key: value for key, value in memory.items() if control(value)}


def _effect_ranges(ranges, unknown=False):
    """Sound bounded union in entry-SP coordinates; overflow becomes top."""
    selected = []
    for begin, end in ranges:
        if (type(begin) is not int or type(end) is not int or
                not -MAX_FRAME_SPAN <= begin < end <= MAX_FRAME_SPAN):
            unknown = True
            continue
        selected.append((begin, end))
    merged = []
    for begin, end in sorted(selected):
        if merged and begin <= merged[-1][1]:
            merged[-1][1] = max(end, merged[-1][1])
        else:
            merged.append([begin, end])
    if len(merged) > MAX_WRITE_RANGES:
        return [], True
    return merged, unknown


def _effects(facts, ranges=(), unknown=True):
    ranges, unknown = _effect_ranges(ranges, unknown)
    body = {'schemaVersion': 'riscv2x86.machine-frame-write-effects.v1',
            'functionSubject': facts['functionSubject'], 'codeDigest': facts['codeDigest'],
            'machineRegionIdentity': (facts.get('machineRegionEvidence') or {}).get('regionIdentity'),
            'entrySpWriteRanges': ranges, 'unknownWrite': bool(unknown),
            'boundedWriteFootprintVerified': not unknown,
            'callerNonnegativeEntrySpMemoryPreserved': not unknown and all(end <= 0 for _, end in ranges),
            'objectPermissionsVerified': False, 'semanticApproval': False,
            'scope': 'normal-execution-may-write-overapproximation-not-object-legality'}
    return dict(body, effectIdentity=identity(body))


def _call_memory(memory, delta, effects, adjustment):
    """Apply child may-writes BEFORE retaining any caller memory facts.

    Missing, unbounded or malformed effects invalidate all memory values.
    A frame/register proof alone never implies preservation of caller data.
    """
    if (delta is None or delta[0] != 'sp' or not isinstance(effects, dict)
            or effects.get('schemaVersion') != 'riscv2x86.machine-frame-write-effects.v1'
            or effects.get('unknownWrite') is not False):
        return {}
    try:
        ranges, unknown = _effect_ranges(effects['entrySpWriteRanges'])
    except (KeyError, TypeError, ValueError):
        return {}
    if unknown:
        return {}
    translated, unknown = _effect_ranges([(delta[1] + a, delta[1] + b) for a, b in ranges])
    if unknown:
        return {}
    return {key: value for key, value in memory.items()
            if key[0] >= delta[1] + adjustment
            and not any(max(key[0], a) < min(key[0] + key[1], b) for a, b in translated)}


def _call_info(state, child, machine, sp, ra, continuation):
    values, memory = state
    delta = values.get(sp)
    aligned = delta is not None and delta[0] == 'sp' and delta[1] % 16 == 0
    frame_safe = bool(delta is not None and delta[0] == 'sp'
                      and -MAX_FRAME_SPAN <= delta[1] <= (-8 if machine == 62 else 0))
    saved_return = memory.get((delta[1], 8)) if aligned and machine == 62 else values.get(ra)
    continuation_ok = saved_return == ('constant', continuation, 8)
    valid = bool(child and child.get('bindingChecked') and aligned and frame_safe and continuation_ok
                 and (child['summary']['normalFrameTransferVerified'] or child['summary']['noNormalReturnVerified']))
    return {'normalFrameTransferVerified': valid,
            'noNormalReturnVerified': bool(valid and child['summary']['noNormalReturnVerified']),
            'summaryIdentity': child['summary']['contractIdentity'] if child else None,
            'preservedRegisters': child['summary']['preservedRegisters'] if valid else [],
            'returnSpAdjustment': 8 if machine == 62 else 0,
            'callEntryAlignmentVerified': aligned, 'callContinuationVerified': continuation_ok,
            'callOwnedFrameBoundaryVerified': frame_safe,
            'bindingChecked': bool(child and child.get('bindingChecked')),
            'frameMemoryEffects': child['summary'].get('frameMemoryEffects') if child else None,
            'scope': 'normal-GPR-frame-transfer-not-full-call-effects-or-ABI'}


def _step(op, state, machine, sp, call=None, *, _assume_write_separation=False, _saved=frozenset()):
    values, memory = dict(state[0]), dict(state[1])
    code = op['opcode']; args = op.get('inputs', []); out = op.get('output'); key = _key(out)
    if code in ('CALL', 'CALLIND', 'CALLOTHER'):
        if not call or not call['normalFrameTransferVerified']:
            return {}, {}
        keep = {_key(v) for v in call['preservedRegisters']}
        delta = values.get(sp)
        values = {k: v for k, v in values.items() if k in keep}
        if delta is not None and delta[0] == 'sp':
            values[sp] = ('sp', delta[1] + call['returnSpAdjustment'], 8)
            memory = _call_memory(memory, delta, call.get('frameMemoryEffects'), call['returnSpAdjustment'])
        else:
            memory = {}
        return values, memory
    vals = [_value(v, state[0]) for v in args]
    result = None
    if code == 'STORE':
        address = vals[1] if len(vals) == 3 else None
        size = args[2].get('size') if len(args) == 3 else None
        if (address is None or address[0] != 'sp' or not isinstance(size, int)
                or args[0].get('addressSpace') != 'ram'):
            # A conditional frame theorem may protect restoration storage,
            # never arbitrary output/scratch data. The normal path forgets all.
            if not (_assume_write_separation and len(args) == 3 and
                    args[0].get('addressSpace') == 'ram' and type(size) is int and 0 < size <= 16):
                memory = {}
            else:
                memory = _control_memory(memory, _saved)
        else:
            offset = address[1]
            for old in list(memory):
                if old[0] < offset + size and offset < old[0] + old[1]:
                    del memory[old]
            if vals[2] is not None:
                memory[offset, size] = vals[2]
    elif code == 'LOAD' and len(args) == 2 and out is not None:
        address = vals[1]
        if address is not None and address[0] == 'sp' and args[0].get('addressSpace') == 'ram':
            result = memory.get((address[1], out['size']))
    elif code == 'COPY' and len(vals) == 1 and vals[0] is not None and vals[0][2] == out['size']:
        result = vals[0]
    elif code in ('INT_ADD', 'INT_SUB') and len(vals) == 2 and all(v is not None for v in vals):
        a, b = vals; sign = 1 if code == 'INT_ADD' else -1
        if a[0] == 'sp' and b[0] == 'constant' and a[2] == b[2] == 8:
            result = ('sp', _signed(a[1] + sign * b[1], 64), 8)
        elif code == 'INT_ADD' and a[0] == 'constant' and b[0] == 'sp' and a[2] == b[2] == 8:
            result = ('sp', _signed(a[1] + b[1], 64), 8)
        elif a[0] == b[0] == 'constant' and a[2] == b[2]:
            result = ('constant', (a[1] + sign * b[1]) & ((1 << (a[2] * 8)) - 1), a[2])
        elif a[0] in ('entry', 'entry-affine') and b[0] == 'constant' and a[2] == b[2] == out['size'] == 8:
            origin, offset = (a[1], 0) if a[0] == 'entry' else a[1]
            offset = _signed(offset + sign * b[1], 64)
            result = ('entry-affine', (origin, offset), 8) if offset else ('entry', origin, 8)
        elif code == 'INT_ADD' and b[0] in ('entry', 'entry-affine') and a[0] == 'constant' and a[2] == b[2] == out['size'] == 8:
            origin, offset = (b[1], 0) if b[0] == 'entry' else b[1]
            offset = _signed(offset + a[1], 64)
            result = ('entry-affine', (origin, offset), 8) if offset else ('entry', origin, 8)
    elif code in ('INT_ZEXT', 'INT_SEXT', 'INT_NEGATE') and len(vals) == 1 and vals[0] is not None and vals[0][0] == 'constant':
        n = vals[0][1]
        if code == 'INT_SEXT': n = _signed(n, vals[0][2] * 8)
        if code == 'INT_NEGATE': n = ~n
        result = ('constant', n & ((1 << (out['size'] * 8)) - 1), out['size'])
    elif code == 'INT_AND' and len(vals) == 2 and all(v is not None for v in vals):
        a, b = vals
        if a[0] == b[0] == 'constant': result = ('constant', a[1] & b[1], out['size'])
        elif machine == 243 and a[0] == 'return' and b == ('constant', (1 << 64) - 2, 8):
            result = a  # ABI entry continuation has instruction alignment.
    if out is not None:
        _put(values, key, result)
    return values, memory


@measured('program_machine_call_contracts.frame-dataflow')
def _lemma(facts, children, *, _assume_write_separation=False):
    cfg = facts['machineControlPrerequisites']; model = facts.get('machineRegisterModel')
    machine = facts['machine']; entry = tuple(cfg['entry']) if cfg['entry'] else None
    reasons = set(); calls = {}; tails = {}; exits = {}
    if facts['relocations']:
        reasons.add('MACHINE_FRAME_CODE_RELOCATION_EFFECT_REQUIRED')
        return _summary(facts, reasons, [], False, False), DerivedContracts({}, {}, {}, token=_TOKEN)
    if model is None or entry is None:
        reasons.add('MACHINE_FRAME_REGISTER_MODEL_REQUIRED')
        return _summary(facts, reasons, [], False, False), DerivedContracts({}, {}, {}, token=_TOKEN)
    registers = model['registers']; by_name = {r['registerName']: _key(r) for r in registers}
    sp = by_name[model['stackName']]; ra = by_name[model['returnName']]
    saved_keys = frozenset(_key(r) for r in registers if r['calleeSaved'])
    initial = {_key(r): ('entry', _key(r), r['size']) for r in registers}
    initial[sp] = ('sp', 0, 8)
    initial_memory = {(0, 8): ('return', 0, 8)} if machine == 62 else {}
    if machine == 243: initial[ra] = ('return', 0, 8)
    nodes = {}; continuations = {}; instruction_rows = {}
    for row in facts['instructions']:
        instruction_rows[row['address']] = row
        ops = row['structuredPcode'] or [{'opcode': 'NOP', 'inputs': [], 'output': None}]
        for i, op in enumerate(ops): nodes[row['address'], i] = op
        continuations[row['address']] = row['address'] + row['size']
    base_edges = {n: [] for n in nodes}
    for edge in cfg['edges']: base_edges[tuple(edge['source'])].append(tuple(edge['target']))
    blocked = set(); used_steps = 0; incoming = {}
    # Removing only independently proved nonreturn continuations is monotone.
    for _ in range(len(nodes) + 1):
        incoming = {entry: (initial, initial_memory)}; queue = deque([entry]); queued = {entry}
        while queue and used_steps < MAX_STEPS:
            node = queue.popleft(); queued.remove(node); used_steps += 1
            op = nodes[node]
            call = _call_info(incoming[node], children.get(node), machine, sp, ra, continuations[node[0]]) if op['opcode'] in ('CALL', 'CALLIND') else None
            state = _step(op, incoming[node], machine, sp, call,
                          _assume_write_separation=_assume_write_separation, _saved=saved_keys)
            for target in (() if node in blocked else base_edges[node]):
                values = {k: v for k, v in state[0].items() if target[0] == node[0] or k[0] != 'unique'}
                memory = state[1]
                if target in incoming:
                    old = incoming[target]
                    values = {k: v for k, v in values.items() if old[0].get(k) == v}
                    memory = {k: v for k, v in memory.items() if old[1].get(k) == v}
                    if (values, memory) == old: continue
                incoming[target] = (values, memory)
                if target not in queued: queue.append(target); queued.add(target)
        if queue:
            reasons.add('MACHINE_FRAME_DATAFLOW_BUDGET_EXCEEDED'); break
        new = {n for n in incoming if nodes[n]['opcode'] in ('CALL', 'CALLIND')
               and _call_info(incoming[n], children.get(n), machine, sp, ra, continuations[n[0]])['noNormalReturnVerified']}
        if new <= blocked: break
        blocked.update(new)
    if not facts['linearByteDecodeComplete'] or facts['gaps']:
        reasons.add('MACHINE_FRAME_REGION_UNPROVEN')
    preserved_at_exits = []; normal_count = 0; memory_requirements = []
    write_ranges = []; unknown_write = False; nonframe_write = False
    for node, state in incoming.items():
        op = nodes[node]; code = op['opcode']; values, memory = state
        delta = values.get(sp); args = op.get('inputs', [])
        if delta is not None and delta[0] == 'sp' and abs(delta[1]) > MAX_FRAME_SPAN:
            reasons.add('MACHINE_FRAME_RANGE_BUDGET_EXCEEDED')
        child = children.get(node)
        if code in ('LOAD', 'STORE'):
            address = _value(args[1], values) if len(args) >= 2 else None
            width = args[2].get('size') if code == 'STORE' and len(args) == 3 else op.get('output', {}).get('size')
            expression = {'kind': 'unknown'}
            if address is not None and address[0] == 'sp':
                expression = {'kind': 'entry-SP-relative', 'offsetBytes': address[1]}
            elif address is not None and address[0] == 'entry':
                expression = {'kind': 'entry-register-value', 'register': {
                    'space': address[1][0], 'offset': address[1][1], 'size': address[1][2]},
                    'pointerRoleVerified': False}
            elif address is not None and address[0] == 'entry-affine':
                origin, offset = address[1]
                expression = {'kind': 'entry-register-plus-constant-modulo-64',
                    'register': {'space': origin[0], 'offset': origin[1], 'size': origin[2]},
                    'offsetBytes': offset, 'pointerRoleVerified': False,
                    'objectBoundsVerified': False}
            elif address is not None and address[0] == 'constant':
                expression = {'kind': 'constant-in-recorded-coordinates', 'value': address[1],
                              'loadBiasRelationVerified': False}
            within = bool(address is not None and address[0] == 'sp' and delta is not None
                          and delta[0] == 'sp' and isinstance(width, int)
                          and delta[1] <= address[1] and address[1] + width <= 0)
            memory_requirements.append({'node': list(node), 'access': 'write' if code == 'STORE' else 'read',
                'widthBytes': width, 'addressVarnode': args[1] if len(args) >= 2 else None,
                'addressExpression': expression, 'withinCurrentAllocatedFrame': within,
                'objectAccessProofProduced': False,
                'requiredFacts': ['code-bound-object-lifetime-bounds-and-permission'] +
                    (['write-region-disjoint-from-live-control-storage'] if code == 'STORE' and not within else []),
                'scope': 'machine-access-obligation-not-object-permission-or-no-alias-proof'})
            memory_requirements[-1]['protectedEntrySpRelativeRanges'] = [
                [start, start + length] for start, length in sorted(_control_memory(memory, saved_keys))]
            instruction = instruction_rows[node[0]]
            memory_requirements[-1]['instructionEvidence'] = {
                'address': node[0], 'bytes': instruction['bytes'], 'size': instruction['size'],
                'pcodeIndex': node[1], 'operation': op}
        if code in ('CALL', 'CALLIND'):
            calls[node] = _call_info(state, child, machine, sp, ra, continuations[node[0]])
            effects = calls[node].get('frameMemoryEffects') or {}
            if not calls[node]['normalFrameTransferVerified'] or effects.get('unknownWrite') is not False:
                unknown_write = True
            if delta is not None and delta[0] == 'sp':
                write_ranges.extend((delta[1] + a, delta[1] + b)
                                    for a, b in effects.get('entrySpWriteRanges', []))
            else:
                unknown_write = True
        is_tail = child is not None and code == 'BRANCH'
        if is_tail:
            summary = child['summary']; before_return = memory.get((0, 8)) if machine == 62 else values.get(ra)
            good_saved = all(values.get(_key(r)) == initial[_key(r)] for r in registers if r['calleeSaved'])
            good = (child['bindingChecked'] and summary['normalFrameTransferVerified']
                    and delta == ('sp', 0, 8) and before_return == ('return', 0, 8) and good_saved)
            no_return = (child['bindingChecked'] and summary['noNormalReturnVerified']
                         and delta is not None and delta[0] == 'sp' and delta[1] % 16 == 0)
            tails[node] = {'normalTailExitVerified': bool(good or no_return),
                           'noNormalReturnVerified': bool(no_return), 'summaryIdentity': summary['contractIdentity'],
                           'returnAddressIdentityVerified': bool(good),
                           'entrySpOffset': delta[1] if delta is not None and delta[0] == 'sp' else None}
            effects = summary.get('frameMemoryEffects') or {}
            if not child['bindingChecked'] or effects.get('unknownWrite') is not False:
                unknown_write = True
            if delta is not None and delta[0] == 'sp':
                write_ranges.extend((delta[1] + a, delta[1] + b)
                                    for a, b in effects.get('entrySpWriteRanges', []))
            else:
                unknown_write = True
            if good:
                normal_count += 1
                preserved_at_exits.append({_key(r) for r in summary['preservedRegisters']
                                           if values.get(_key(r)) == initial.get(_key(r))})
        if code == 'RETURN':
            normal_count += 1
            actual_return = _value(args[0], values) if len(args) == 1 else None
            saved = {_key(r) for r in registers if values.get(_key(r)) == initial[_key(r)]}
            good_saved = all(_key(r) in saved for r in registers if r['calleeSaved'])
            good = delta == ('sp', 8 if machine == 62 else 0, 8) and actual_return == ('return', 0, 8) and good_saved
            exits[node] = {'returnAddressIdentityVerified': actual_return == ('return', 0, 8),
                           'postInstructionSpOffset': delta[1] if delta is not None and delta[0] == 'sp' else None,
                           'normalFrameExitVerified': good}
            if not good: reasons.add('MACHINE_FRAME_RETURN_OR_SAVED_STATE_UNPROVEN')
            preserved_at_exits.append(saved)
        if code == 'STORE':
            address = _value(args[1], values) if len(args) == 3 else None
            size = args[2].get('size', 0) if len(args) == 3 else 0
            supported = (len(args) == 3 and args[0].get('addressSpace') == 'ram'
                         and type(size) is int and 0 < size <= 16)
            within = bool(supported and address is not None and address[0] == 'sp'
                          and delta is not None and delta[0] == 'sp'
                          and delta[1] <= address[1] and address[1] + size <= 0)
            nonframe_write |= not within
            if supported and address is not None and address[0] == 'sp':
                write_ranges.append((address[1], address[1] + size))
            else:
                unknown_write = True
            if not supported:
                reasons.add('MACHINE_FRAME_STORE_EFFECT_UNSUPPORTED')
                reasons.add('MACHINE_FRAME_NONLOCAL_WRITE_SEPARATION_REQUIRED')
        if op.get('output') and op['output'].get('space') == 'ram':
            unknown_write = True
            reasons.add('MACHINE_FRAME_STORE_EFFECT_UNSUPPORTED')
            reasons.add('MACHINE_FRAME_NONLOCAL_WRITE_SEPARATION_REQUIRED')
    for row in cfg['nodes']:
        node = tuple(row['node'])
        if node not in incoming: continue
        for reason in row['reasonCodes']:
            if reason == 'MACHINE_CFG_CALL_EFFECT_CONTRACT_REQUIRED' and calls.get(node, {}).get('normalFrameTransferVerified'): continue
            if reason == 'MACHINE_CFG_TERMINAL_CALL_RETURN_CONTRACT_REQUIRED' and calls.get(node, {}).get('noNormalReturnVerified'): continue
            if reason == 'MACHINE_CFG_EXTERNAL_TRANSFER_CONTRACT_REQUIRED' and tails.get(node, {}).get('normalTailExitVerified'): continue
            reasons.add(reason)
    for node, child in children.items():
        if node not in incoming: continue
        if not child['bindingChecked']: reasons.add('MACHINE_CALL_DYNAMIC_BINDING_REQUIRED')
        if not (child['summary']['normalFrameTransferVerified'] or child['summary']['noNormalReturnVerified']):
            reasons.add('MACHINE_CALLEE_FRAME_LEMMA_REQUIRED')
    if not incoming: reasons.add('MACHINE_FRAME_ENTRY_REQUIRED')
    # A normal register/frame exit may coexist with caller-data writes. Only
    # unresolved restoration/control makes separation a frame prerequisite.
    # Object permissions and may-write effects stay explicit separate obligations.
    if nonframe_write and reasons and not _assume_write_separation:
        reasons.add('MACHINE_FRAME_NONLOCAL_WRITE_SEPARATION_REQUIRED')
    if any(reason.startswith('MACHINE_CFG_') or reason in (
            'MACHINE_FRAME_REGION_UNPROVEN', 'MACHINE_FRAME_DATAFLOW_BUDGET_EXCEEDED',
            'MACHINE_FRAME_RANGE_BUDGET_EXCEEDED') for reason in reasons):
        unknown_write = True
    preserved = set.intersection(*preserved_at_exits) if preserved_at_exits else set()
    summary = _summary(facts, reasons, [r for r in registers if _key(r) in preserved and _key(r) != sp],
                       bool(normal_count and not reasons), bool(not normal_count and incoming and not reasons),
                       memory_effects=_effects(facts, write_ranges, unknown_write))
    return summary, DerivedContracts(calls, tails, exits, token=_TOKEN, reached=incoming,
                                     memory_requirements=memory_requirements)


def _summary(facts, reasons, preserved, frame, no_return, *, memory_effects=None):
    body = {'schemaVersion': 'riscv2x86.derived-normal-machine-frame-contract.v2',
            'functionSubject': facts['functionSubject'],
            'functionSymbol': facts['functionSymbol'], 'entryAddress': facts['virtualAddress'],
            'codeDigest': facts['codeDigest'],
            'machineRegionIdentity': (facts.get('machineRegionEvidence') or {}).get('regionIdentity'),
            'normalFrameTransferVerified': frame,
            'noNormalReturnVerified': no_return, 'preservedRegisters': preserved,
            'frameMemoryEffects': memory_effects if memory_effects is not None else _effects(facts),
            'callerDataPreservationImpliedByFrame': False,
            'reasonCodes': sorted(reasons),
            'entryAssumptions': ['ABI-entry-stack-alignment', 'valid-instruction-aligned-return-continuation',
                                 'entry-return-storage-valid', 'unaltered-code-and-normal-machine-execution',
                                 'recorded-readonly-mappings-and-bytes-unchanged'],
            'scope': 'normal-integer-register-frame-not-memory-legality-exceptions-termination-or-full-ABI',
            'completeMachineAbiVerified': False, 'semanticApproval': False}
    return dict(body, contractIdentity=identity(body))


def _conditional_frame(facts, children, ordinary):
    """Derive P => frame over the SAME transfer engine; never derive P.

    P protects only return and frame-restoration storage, not all caller data.
    All other memory values are invalidated even under P. Object permissions
    and effects remain separate obligations; this theorem is not call authority.
    The conditional context is intentionally discarded, so no public checker or
    call consumer can accidentally acquire its assumed memory effects.
    """
    if 'MACHINE_FRAME_NONLOCAL_WRITE_SEPARATION_REQUIRED' not in ordinary['reasonCodes']:
        return None
    summary, context = _lemma(facts, children, _assume_write_separation=True)
    writes = [r for r in context.memory_requirements
              if r['access'] == 'write' and not r['withinCurrentAllocatedFrame']
              and r['protectedEntrySpRelativeRanges']]
    # An explicit RAM output has no supported STORE address semantics. Its
    # ordinary reason remains in summary, so it cannot acquire this theorem.
    premises = []
    for access in writes:
        predicate = {'kind': 'effective-write-range-disjoint-from-protected-storage',
            'node': access['node'], 'widthBytes': access['widthBytes'],
            'addressExpression': access['addressExpression'], 'addressVarnode': access['addressVarnode'],
            'protectedEntrySpRelativeRanges': access['protectedEntrySpRelativeRanges'],
            'protectedStorageKind': 'return-and-frame-restoration-values',
            'callerDataMayChange': True,
            'addressArithmetic': 'machine-64-bit-modular-byte-footprint',
            'instructionEvidence': access['instructionEvidence'],
            'quantification': 'every-normal-execution-reaching-this-operation',
            'satisfied': False}
        premises.append(dict(predicate, premiseIdentity=identity({
            'subject': facts['functionSubject'], 'codeDigest': facts['codeDigest'],
            'machineRegionIdentity': (facts.get('machineRegionEvidence') or {}).get('regionIdentity'),
            'predicate': predicate})))
    body = {'schemaVersion': 'riscv2x86.conditional-machine-frame-contract.v2',
        'functionSubject': facts['functionSubject'], 'codeDigest': facts['codeDigest'],
        'machineRegionIdentity': (facts.get('machineRegionEvidence') or {}).get('regionIdentity'),
        'ordinaryContractIdentity': ordinary['contractIdentity'],
        'normalFrameTransferUnderSeparationVerified': summary['normalFrameTransferVerified'],
        'noNormalReturnUnderSeparationVerified': summary['noNormalReturnVerified'],
        'entryAssumptions': summary['entryAssumptions'],
        'preservedRegistersUnderSeparation': summary['preservedRegisters'],
        'frameMemoryEffectsUnderSeparation': summary['frameMemoryEffects'],
        'premises': premises, 'premisesVerified': False,
        'remainingReasonCodes': summary['reasonCodes'],
        'ordinaryCallConsumptionGranted': False, 'objectAccessProofProduced': False,
        'completeMachineAbiVerified': False, 'semanticApproval': False,
        'scope': 'conditional-normal-frame-theorem-not-premise-proof-or-call-authority'}
    return dict(body, conditionalContractIdentity=identity(body))


def derive(raw, root, derive_region):
    """Bounded dependency traversal. Candidate and bound contracts stay distinct."""
    digest = 'sha256:' + hashlib.sha256(raw).hexdigest()
    summaries = {}; active = set(); records = []; contexts = {}; total_bytes = 0
    from .program_machine_inventory import symbol_subject, effective_region
    root_key = identity(root['functionSubject'])
    regions = {root_key: root}

    def visit(facts, depth):
        nonlocal total_bytes
        facts = effective_region(facts)
        address = facts['virtualAddress']
        key = identity(facts['functionSubject'])
        region = (address, facts['byteSize'], facts['functionSubject']['symbol']['sectionIndex'])
        if key in summaries: return summaries[key]
        if region in active or depth > MAX_DEPTH or len(active) + len(summaries) >= MAX_FUNCTIONS or total_bytes + facts['byteSize'] > MAX_TOTAL_BYTES:
            return _summary(facts, {'MACHINE_CALL_RECURSION_OR_BUDGET_CONTRACT_REQUIRED'}, [], False, False)
        total_bytes += facts['byteSize']; active.add(region)
        targets = {x['entryAddress']: x for x in facts['externalTransferIdentities']}
        children = {}; links = []
        initially_reachable = {tuple(n['node']) for n in facts['machineControlPrerequisites']['nodes'] if n['reachable']}
        for op in facts['controlOperations']:
            if (op['instructionAddress'], op['pcodeIndex']) not in initially_reachable:
                continue
            if op['opcode'] in ('CALLIND', 'BRANCHIND') and not any(
                    r['node'] == [op['instructionAddress'], op['pcodeIndex']] and
                    r['allTargetsInternalInstructionBoundaries'] for r in
                    facts['machineControlPrerequisites']['indirectControlTargets']):
                links.append({'node': [op['instructionAddress'], op['pcodeIndex']],
                              'reasonCode': 'MACHINE_CALL_INDIRECT_TARGET_REQUIRED'})
            if op['opcode'] not in ('CALL', 'BRANCH') or not op['inputs']: continue
            operand = op['inputs'][0]
            target = targets.get(operand.get('offset')) if operand.get('space') == 'ram' else None
            if (target is None and op['opcode'] == 'CALL' and operand.get('space') == 'ram'
                    and operand.get('offset') == address):
                target = {'entryAddress': address, 'disposition': 'defined-function-entry',
                          'symbols': [facts['functionSubject']['symbol']]}
            if target is None:
                if op['opcode'] == 'CALL':
                    links.append({'node': [op['instructionAddress'], op['pcodeIndex']],
                                  'targetAddress': operand.get('offset'),
                                  'reasonCode': 'MACHINE_CALL_INTERNAL_TARGET_CONTRACT_REQUIRED'})
                continue
            candidates = target.get('symbols', []) if target['disposition'] == 'defined-function-entry' else [target.get('symbol', {})]
            candidates = [s for s in candidates if s.get('defined') and s.get('type') == 2 and s.get('size', 0) > 0]
            unique = {(s['value'], s['size'], s['sectionIndex']) for s in candidates}
            if len(unique) != 1:
                links.append({'node': [op['instructionAddress'], op['pcodeIndex']],
                              'targetAddress': target['entryAddress'],
                              'candidateFunctionSymbol': target.get('symbol', {}).get('name'),
                              'candidateSubjects': [symbol_subject(digest, s) for s in candidates],
                              'reasonCode': 'MACHINE_CALLEE_UNIQUE_SIZED_DEFINITION_REQUIRED'})
                continue
            selected = min(candidates, key=lambda s: (s['tableIndex'], s['entryIndex']))
            child_subject = symbol_subject(digest, selected)
            child_key = identity(child_subject)
            bound = target['disposition'] == 'defined-function-entry'
            # A slot is deliberately not bound by a declaration, name, or a
            # same-image candidate definition, including protected spellings.
            try:
                if child_key not in regions:
                    if (depth + 1 > MAX_DEPTH or len(active) + len(summaries) >= MAX_FUNCTIONS
                            or total_bytes + selected['size'] > MAX_TOTAL_BYTES):
                        links.append({'node': [op['instructionAddress'], op['pcodeIndex']],
                                      'targetAddress': target['entryAddress'],
                                      'candidateFunctionSymbol': selected['name'], 'candidateSubject': child_subject,
                                      'reasonCode': 'MACHINE_CALL_RECURSION_OR_BUDGET_CONTRACT_REQUIRED'})
                        continue
                    regions[child_key] = derive_region(raw, subject=child_subject)
                child_facts = regions[child_key]
                if child_facts['functionSubject'] != child_subject: raise ValueError('MACHINE_CALLEE_ENTRY_JOIN_MISMATCH')
                child_summary = visit(child_facts, depth + 1)
            except ValueError as exc:
                links.append({'node': [op['instructionAddress'], op['pcodeIndex']],
                              'targetAddress': target['entryAddress'], 'reasonCode': str(exc),
                              'candidateFunctionSymbol': selected['name'], 'candidateSubject': child_subject})
                continue
            node = (op['instructionAddress'], op['pcodeIndex'])
            children[node] = {'summary': child_summary, 'bindingChecked': bound}
            links.append({'node': list(node), 'targetAddress': target['entryAddress'],
                          'candidateEntryAddress': selected['value'], 'candidateFunctionSymbol': selected['name'],
                          'candidateSubject': child_subject,
                          'bindingChecked': bound, 'bindingScope': 'encoded-direct-image-address' if bound else 'dynamic-slot-selection-unproved',
                          'candidateNormalFrameTransferVerified': child_summary['normalFrameTransferVerified'],
                          'candidateNoNormalReturnVerified': child_summary['noNormalReturnVerified'],
                          'candidateReasonCodes': child_summary['reasonCodes'],
                          'contractIdentity': child_summary['contractIdentity']})
        summary, context = _lemma(facts, children)
        for link in links:
            link['reachableUnderDerivedNormalFlow'] = tuple(link['node']) in context.reached
        summary = dict(summary, imageDigest=digest, functionSubject=facts['functionSubject'])
        # Seal the full subject, including the exact image, into the identity.
        summary['contractIdentity'] = identity({k: v for k, v in summary.items() if k != 'contractIdentity'})
        summaries[key] = summary; contexts[key] = context
        records.append({'entryAddress': address, 'functionSymbol': facts['functionSymbol'],
                        'functionSubject': facts['functionSubject'],
                        'byteSize': facts['byteSize'], 'contract': summary, 'dependencies': links,
                        'regionDiagnostics': region_diagnostics(facts),
                        'conditionalFrameContract': _conditional_frame(facts, children, summary),
                        'memoryAccessRequirements': context.memory_requirements})
        active.remove(region)
        return summary

    summary = visit(root, 0)
    return {'schemaVersion': 'riscv2x86.derived-machine-call-contract-graph.v1', 'imageDigest': digest,
            'rootContract': summary, 'functions': sorted(records, key=lambda r: (r['entryAddress'], identity(r['functionSubject']))),
            'analyzedFunctionCount': len(records), 'analyzedCodeBytes': total_bytes,
            'limits': {'functions': MAX_FUNCTIONS, 'depth': MAX_DEPTH, 'codeBytes': MAX_TOTAL_BYTES,
                       'frameSpanBytes': MAX_FRAME_SPAN, 'dataflowStepsPerFunction': MAX_STEPS,
                       'conditionalDataflowStepsPerFunction': MAX_STEPS, 'writeRanges': MAX_WRITE_RANGES},
            'semanticApproval': False, 'completeMachineAbiVerified': False,
            'scope': 'rederived-normal-frame-lemmas-and-explicit-binding-obligations'}, contexts.get(
                root_key, DerivedContracts({}, {}, {}, token=_TOKEN))


def region_diagnostics(facts):
    """Retain exact failure sites without copying every child instruction."""
    control = facts['machineControlPrerequisites']
    failed = [n for n in control['nodes'] if n['reachable'] and n['reasonCodes']]
    addresses = {n['node'][0] for n in failed}
    return {'functionSubject': facts['functionSubject'], 'codeDigest': facts['codeDigest'],
            'analysisStage': 'before-derived-call-contract-consumption',
            'decodedByteCount': facts['decodedByteCount'], 'byteSize': facts['byteSize'],
            'linearByteDecodeComplete': facts['linearByteDecodeComplete'],
            'declaredFunctionBoundaryContradicted': facts['declaredFunctionBoundaryContradicted'],
            'gaps': facts['gaps'], 'failureByteWindows': facts['failureByteWindows'],
            'machineRegionEvidence': facts.get('machineRegionEvidence'),
            'declaredRegionGaps': facts.get('declaredRegionGaps', []),
            'declaredExtentEvidence': facts.get('declaredExtentEvidence'),
            'extentEvidence': facts['extentEvidence'],
            'indirectControlTargets': control['indirectControlTargets'],
            'failedControlNodes': failed,
            'controlInstructionEvidence': [r for r in facts['instructions'] if r['address'] in addresses],
            'terminalDecodedInstructions': facts['instructions'][-3:],
            'directBranchBoundaryObservations': facts['directBranchBoundaryObservations'],
            'scope': 'exact-child-region-failure-evidence-not-range-repair-or-approval'}
