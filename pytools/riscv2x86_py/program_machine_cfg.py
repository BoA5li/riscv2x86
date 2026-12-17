"""Normal-flow and affine SP prerequisites from the ORIGINAL decoder inventory.

This is not an instruction decoder or a translator. Only structured SLEIGH
operations from program_machine_inventory are consumed. P-code-local branches
remain local; no mnemonic matching, invented tail calls, call contracts, or
exception/return-address guarantees are used. All conditional edges are kept.
"""
from collections import deque
from .verification_session import measured

MAX_STEPS = 1000000
MASK = (1 << 64) - 1


def _key(var):
    if not isinstance(var, dict) or var.get('space') not in ('register', 'unique'):
        return None
    if (type(var.get('offset')) is not int or var['offset'] < 0
            or type(var.get('size')) is not int or not 0 < var['size'] <= 16):
        raise ValueError('MACHINE_CFG_VARNODE_INVALID')
    return var['space'], var['offset'], var['size']


def _signed(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value & (1 << (bits - 1)) else value


def _value(var, state):
    if not isinstance(var, dict):
        return None
    if var.get('space') == 'const' and type(var.get('offset')) is int:
        size = var.get('size')
        if type(size) is not int or not 0 < size <= 8:
            return None
        return 0, var['offset'] & ((1 << (size * 8)) - 1), size
    return state.get(_key(var))


def _transfer(op, state, contract=None, stack_register=None):
    result = dict(state)
    output = op.get('output'); key = _key(output)
    if op['opcode'] in ('CALL', 'CALLIND', 'CALLOTHER'):
        if not contract or not contract['normalFrameTransferVerified']:
            return {}
        keep = {_key(v) for v in contract['preservedRegisters']}
        result = {k: v for k, v in state.items() if k in keep}
        value = state.get(stack_register)
        if value is not None and value[2] == 8:
            result[stack_register] = (value[0], (value[1] + contract['returnSpAdjustment']) & MASK, 8)
        return result
    if key is None:
        return result
    # Partial register writes invalidate every overlapping register view.
    for old in list(result):
        if old[0] == key[0] and old[1] < key[1] + key[2] and key[1] < old[1] + old[2]:
            del result[old]
    args = [_value(v, state) for v in op.get('inputs', [])]
    width = key[2]; mask = (1 << (8 * width)) - 1
    value = None; code = op['opcode']
    if code == 'COPY' and len(args) == 1 and args[0] is not None and args[0][2] == width:
        value = args[0]
    elif code in ('INT_ADD', 'INT_SUB') and len(args) == 2 and all(v is not None and v[2] == width for v in args):
        sign = 1 if code == 'INT_ADD' else -1
        value = ((args[0][0] + sign * args[1][0]) & mask,
                 (args[0][1] + sign * args[1][1]) & mask, width)
    elif code in ('INT_ZEXT', 'INT_SEXT') and len(args) == 1 and args[0] is not None and args[0][0] == 0:
        constant = args[0][1] if code == 'INT_ZEXT' else _signed(args[0][1], args[0][2] * 8)
        value = 0, constant & mask, width
    elif code == 'INT_MULT' and len(args) == 2 and all(v is not None and v[2] == width for v in args):
        left, right = args
        if left[0] == 0:
            value = right[0] * left[1] & mask, right[1] * left[1] & mask, width
        elif right[0] == 0:
            value = left[0] * right[1] & mask, left[1] * right[1] & mask, width
    if value is not None:
        result[key] = value
    return result


@measured('program_machine_cfg.analyze')
def analyze(instructions, address, end, machine, *, decode_complete, other_entries=(), stack_register=None,
            external_transfers=None, _contracts=None, _image=None, _explore_ecall_returns=False):
    """Conservative normal-flow prerequisites, never a complete ABI certificate."""
    if machine not in (62, 243) or type(address) is not int or type(end) is not int or end <= address:
        raise ValueError('MACHINE_CFG_REGION_INVALID')
    if _explore_ecall_returns and _contracts is not None:
        raise ValueError('MACHINE_CFG_DIAGNOSTIC_RETURN_MODE_WITH_CONTRACTS')
    if _contracts is not None:
        from .program_machine_call_contracts import DerivedContracts
        if not isinstance(_contracts, DerivedContracts):
            raise ValueError('MACHINE_DERIVED_CONTRACT_PRODUCER_REQUIRED')
    call_contracts = _contracts.calls if _contracts is not None else {}
    tail_contracts = _contracts.tails if _contracts is not None else {}
    nodes = {}; starts = {}; order = []; op_counts = {}; previous_end = address
    ecall_sites = set()
    sp = _key(stack_register) if stack_register is not None else None
    if sp is not None and (sp[0] != 'register' or sp[2] != 8):
        raise ValueError('MACHINE_CFG_STACK_REGISTER_INVALID')
    for row in instructions:
        pc, size = row['address'], row['size']
        if type(pc) is not int or type(size) is not int or pc != previous_end or not 0 < size <= 15 or pc + size > end:
            raise ValueError('MACHINE_CFG_INSTRUCTION_RANGE_INVALID')
        previous_end = pc + size
        ops = row['structuredPcode'] or [{'opcode': 'NOP', 'output': None, 'inputs': []}]
        if (_explore_ecall_returns and machine == 243 and size == 4
                and row.get('bytes') == '73000000'
                and sum(op['opcode'] == 'CALLOTHER' for op in ops) == 1):
            ecall_sites.add(pc)
        op_counts[pc] = len(ops)
        starts[pc] = (pc, 0); order.append(pc)
        for index, op in enumerate(ops):
            nodes[pc, index] = op
            for var in [op.get('output'), *op.get('inputs', [])]:
                if isinstance(var, dict) and var.get('space') == 'register' and var.get('registerName') == ('RSP' if machine == 62 else 'sp'):
                    found = _key(var)
                    if found[2] != 8 or sp is not None and sp != found:
                        raise ValueError('MACHINE_CFG_STACK_REGISTER_INVALID')
                    sp = found
    next_pc = dict(zip(order, order[1:])); edges = {node: [] for node in nodes}
    issues = {node: [] for node in nodes}; calls = []; returns = []; escapes = []
    external_transfers = external_transfers or {}
    tail_candidates = []; terminal_calls = []

    def fallthrough(node):
        pc, index = node
        target = (pc, index + 1) if (pc, index + 1) in nodes else starts.get(next_pc.get(pc))
        if target is None:
            issues[node].append('MACHINE_CFG_REGION_FALLTHROUGH')
        else:
            edges[node].append((target, 'flow'))

    for node, op in nodes.items():
        code = op['opcode']; args = op.get('inputs', [])
        if code in ('BRANCH', 'CBRANCH'):
            dest = args[0] if args else {}
            target = None
            if dest.get('space') == 'ram':
                target = starts.get(dest.get('offset'))
                if target is None:
                    outside = not address <= dest.get('offset', address) < end
                    reason = ('MACHINE_CFG_EXTERNAL_TRANSFER_CONTRACT_REQUIRED' if outside
                              else 'MACHINE_CFG_BRANCH_NOT_INSTRUCTION_BOUNDARY')
                    if not tail_contracts.get(node, {}).get('normalTailExitVerified'):
                        issues[node].append(reason)
                    escape = {'node': list(node), 'target': dest.get('offset'),
                              'targetIdentity': external_transfers.get(dest.get('offset')),
                              'kind': 'external-transfer' if outside else 'invalid-interior-target'}
                    escapes.append(escape)
                    if outside and code == 'BRANCH':
                        tail_candidates.append(dict(escape, kind='tail-transfer-candidate',
                                                    tailCallVerified=False))
            elif dest.get('space') == 'const' and type(dest.get('offset')) is int and type(dest.get('size')) is int and 0 < dest['size'] <= 8:
                target = (node[0], node[1] + _signed(dest['offset'], dest['size'] * 8))
                if target not in nodes:
                    count = op_counts[node[0]]
                    target = starts.get(next_pc.get(node[0])) if target[1] == count else None
                    if target is None:
                        issues[node].append('MACHINE_CFG_LOCAL_BRANCH_OUTSIDE_INSTRUCTION')
            else:
                issues[node].append('MACHINE_CFG_BRANCH_TARGET_UNRESOLVED')
            if target in nodes:
                edges[node].append((target, 'branch'))
            if code == 'CBRANCH':
                if len(args) != 2:
                    issues[node].append('MACHINE_CFG_BRANCH_CONDITION_MISSING')
                fallthrough(node)
        elif code in ('BRANCHIND', 'CALLOTHER'):
            issues[node].append('MACHINE_CFG_UNRESOLVED_CONTROL_EFFECT')
            if code == 'CALLOTHER' and node[0] in ecall_sites:
                issues[node].append('MACHINE_CFG_ECALL_RETURN_EFFECT_CONTRACT_REQUIRED')
                fallthrough(node)
                edges[node] = [(target, 'conditional-on-ecall-return') for target, _ in edges[node]]
        elif code in ('CALL', 'CALLIND'):
            contract = call_contracts.get(node, {})
            frame_verified = contract.get('normalFrameTransferVerified', False)
            no_return = contract.get('noNormalReturnVerified', False)
            callee = args[0] if args else None
            call = {'node': list(node), 'kind': code, 'target': callee,
                    'targetIdentity': external_transfers.get(callee.get('offset'))
                        if isinstance(callee, dict) and callee.get('space') == 'ram' else None,
                    'returnBehavior': 'no-normal-return-proved' if no_return else
                        'frame-proved-if-normal-return' if frame_verified else 'unknown',
                    'calleeNormalFrameTransferVerified': frame_verified,
                    'frameContractIdentity': contract.get('summaryIdentity')}
            calls.append(call)
            if not frame_verified:
                issues[node].append('MACHINE_CFG_CALL_EFFECT_CONTRACT_REQUIRED')
            # The successor is possible ONLY if the unresolved callee returns.
            if no_return:
                terminal_calls.append(dict(call, kind='proved-no-normal-return', noReturnVerified=True))
            elif (node[0], node[1] + 1) in nodes or next_pc.get(node[0]) in starts:
                fallthrough(node)
            else:
                terminal_calls.append(dict(call, kind='terminal-call-return-behavior-unproved',
                                           noReturnVerified=False))
                issues[node].append('MACHINE_CFG_TERMINAL_CALL_RETURN_CONTRACT_REQUIRED')
            edges[node] = [(n, 'conditional-on-callee-return') for n, _ in edges[node]]
        elif code == 'RETURN':
            returns.append(node)
            if len(args) != 1:
                issues[node].append('MACHINE_CFG_RETURN_TARGET_MISSING')
        else:
            fallthrough(node)
        if node[0] in other_entries and node[0] != address:
            issues[node].append('MACHINE_CFG_OVERLAPPING_FUNCTION_ENTRY')

    entry = starts.get(address)
    from .program_machine_indirect import resolve
    indirect = resolve(nodes, starts, edges, entry, image_bytes=_image)
    for target_fact in indirect:
        if target_fact['allTargetsInternalInstructionBoundaries']:
            issues[tuple(target_fact['node'])].remove('MACHINE_CFG_UNRESOLVED_CONTROL_EFFECT')
    reached = set(); pending = [entry] if entry else []
    while pending:
        node = pending.pop()
        if node in reached:
            continue
        reached.add(node); pending.extend(n for n, _ in edges[node])
    reasons = {r for node in reached for r in issues[node]}
    if not decode_complete or previous_end != end:
        reasons.add('MACHINE_CFG_DECODE_INCOMPLETE')
    if entry is None:
        reasons.add('MACHINE_CFG_ENTRY_MISSING')
    incoming = {entry: {sp: (1, 0, 8)} if sp else {}} if entry else {}
    queue = deque([entry] if entry else []); queued = set(queue); steps = 0
    while queue and steps < MAX_STEPS:
        node = queue.popleft(); queued.remove(node); steps += 1
        state = _transfer(nodes[node], incoming[node], call_contracts.get(node), sp)
        for target, _ in edges[node]:
            new = {k: v for k, v in state.items() if target[0] == node[0] or k[0] != 'unique'}
            if target in incoming:
                old = incoming[target]
                new = {k: v for k, v in new.items() if old.get(k) == v}
                if new == old:
                    continue
            incoming[target] = new
            if target not in queued:
                queue.append(target); queued.add(target)
    if queue:
        reasons.add('MACHINE_CFG_DATAFLOW_BUDGET_EXCEEDED')

    def offset(node):
        value = incoming.get(node, {}).get(sp)
        return _signed(value[1], 64) if value is not None and value[0] == 1 and value[2] == 8 else None

    checked_exits = _contracts.exits if _contracts is not None else {}
    def joined_offset(node, checked):
        original = offset(node)
        if original is not None and checked is not None and original != checked:
            raise ValueError('MACHINE_FRAME_DERIVED_OFFSET_CONFLICT')
        return checked if checked is not None else original

    exits = [{'node': list(n), 'postInstructionSpOffset': joined_offset(n, checked_exits.get(n, {}).get('postInstructionSpOffset')),
              'expectedPostInstructionSpOffset': 8 if machine == 62 else 0,
              'returnAddressIdentityVerified': checked_exits.get(n, {}).get('returnAddressIdentityVerified', False)}
             for n in returns if n in reached]
    call_sites = []
    for call in calls:
        node = tuple(call['node'])
        if node not in reached:
            continue
        delta = offset(starts[node[0]])
        call_sites.append({**call, 'entrySpOffset': delta,
                           'stackAlignmentSatisfied': None if delta is None else (delta + (8 if machine == 62 else 0)) % 16 == 0,
                           'stackAlignmentStatus': 'unknown' if delta is None else
                               ('satisfied' if (delta + (8 if machine == 62 else 0)) % 16 == 0 else 'violated'),
                           'calleeEffectsVerified': False})
    tail_sites = [dict(row, entrySpOffset=joined_offset(tuple(row['node']), tail_contracts.get(tuple(row['node']), {}).get('entrySpOffset')),
                       expectedEntrySpOffset=0, expectedOffsetAppliesToReturningTail=True,
                       returnAddressIdentityVerified=tail_contracts.get(tuple(row['node']), {}).get('returnAddressIdentityVerified', False),
                       calleeSavedRegistersVerified=False,
                       noNormalReturnVerified=tail_contracts.get(tuple(row['node']), {}).get('noNormalReturnVerified', False),
                       normalTailExitVerified=tail_contracts.get(tuple(row['node']), {}).get('normalTailExitVerified', False),
                       frameContractIdentity=tail_contracts.get(tuple(row['node']), {}).get('summaryIdentity'))
                  for row in tail_candidates if tuple(row['node']) in reached]
    terminal_sites = [row for row in terminal_calls if tuple(row['node']) in reached]
    stack_reasons = []
    if not sp:
        stack_reasons.append('MACHINE_FRAME_STACK_REGISTER_UNAVAILABLE')
    if not exits and not tail_sites and not terminal_sites:
        stack_reasons.append('MACHINE_FRAME_NORMAL_RETURN_UNAVAILABLE')
    if any(not row['normalTailExitVerified'] for row in tail_sites):
        stack_reasons.append('MACHINE_FRAME_TAIL_EXIT_CONTRACT_REQUIRED')
    if any(not row['noReturnVerified'] for row in terminal_sites):
        stack_reasons.append('MACHINE_FRAME_TERMINAL_CALL_CONTRACT_REQUIRED')
    if any(e['postInstructionSpOffset'] != e['expectedPostInstructionSpOffset'] for e in exits):
        stack_reasons.append('MACHINE_FRAME_RETURN_STACK_OFFSET_UNPROVEN')
    if any(not row['calleeNormalFrameTransferVerified'] for row in call_sites):
        stack_reasons.append('MACHINE_FRAME_CALLEE_TRANSFER_REQUIRED')
    if reasons:
        stack_reasons.append('MACHINE_FRAME_CONTROL_FLOW_INCOMPLETE')
    footprints = []
    if _explore_ecall_returns:
        for node in sorted(reached):
            op = nodes[node]
            opcode = op['opcode']
            if opcode not in ('LOAD', 'STORE'):
                continue
            args = op.get('inputs', [])
            expected_count = 2 if opcode == 'LOAD' else 3
            value = op.get('output') if opcode == 'LOAD' else args[-1] if args else None
            width = value.get('size') if isinstance(value, dict) else None
            location = None
            if len(args) == expected_count and args[0].get('addressSpace') == 'ram':
                location = _value(args[1], incoming.get(node, {}))
            stack_range = None
            if (not queue and sp is not None and location is not None and location[0] == 1
                    and location[2] == 8 and type(width) is int and 0 < width <= 16):
                start = _signed(location[1], 64)
                if start + width < 1 << 63:
                    stack_range = [start, start + width]
            footprints.append({'node': list(node), 'opcode': opcode, 'widthBytes': width,
                               'entrySpRelativeRange': stack_range,
                               'addressStatus': ('affine-entry-stack-relative' if stack_range is not None
                                                 else 'unresolved')})
    # Even an exact SP result is NOT a proof of saved registers, return-address
    # identity, legal memory, exceptional exits or termination.
    return {'schemaVersion': 'riscv2x86.decoded-machine-control-prerequisites.v2',
            'entry': list(entry) if entry else None, 'region': [address, end],
            **({'diagnosticMemoryFootprints': footprints} if _explore_ecall_returns else {}),
            'nodes': [{'node': list(n), 'opcode': nodes[n]['opcode'], 'reachable': n in reached,
                       'reasonCodes': issues[n]}
                      for n in sorted(nodes)],
            'edges': [{'source': list(n), 'target': list(t), 'kind': kind}
                      for n in sorted(nodes) for t, kind in edges[n]],
            'reachableInstructionAddresses': sorted({n[0] for n in reached}),
            'unreachableDecodedInstructionAddresses': sorted(set(starts) - {n[0] for n in reached}),
            'callSites': call_sites, 'returnSites': exits, 'branchEscapes': escapes,
            'tailTransferCandidates': tail_sites, 'terminalCallSites': terminal_sites,
            'indirectControlTargets': indirect,
            'exitSites': [dict(row, kind='direct-return') for row in exits] + tail_sites + terminal_sites,
            'normalControlFlowClosed': not reasons, 'reasonCodes': sorted(reasons),
            'stackPointerRelationChecked': not stack_reasons,
            'stackReasonCodes': sorted(stack_reasons),
            'calleeSavedRegistersVerified': False, 'exceptionalControlFlowVerified': False,
            'machineAbiClosureVerified': False, 'canonicalInstructionCoverageVerified': False,
            'scope': 'decoded-region-normal-flow-and-affine-SP-not-function-ABI-access-or-execution-proof'}
