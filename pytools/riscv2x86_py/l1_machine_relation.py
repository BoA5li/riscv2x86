"""Contract-scoped function relations over original SLEIGH machine semantics.

Fixed LP64 integer/pointer arguments, integer/void return, checked private and
explicit public byte memory, and complete finite feasible paths are supported.
General loops need invariants; calls, unmodelled state and unsupported arithmetic
remain inconclusive. No new translation path or whole-program claim is created.
"""
from dataclasses import dataclass, field
import time

import z3

from .project_build_records import identity
from . import program_machine_inventory as inventory

MAX_PATHS = 128
MAX_STEPS = 8192
SOLVER_MS = 2000
PROOF_SECONDS = 10
MAX_STACK_BYTES = 4096
MAX_LOOP_VISITS = 16


class Unsupported(ValueError):
    pass


def fit(value, bits, *, signed=False):
    width = value.size()
    if width == bits:
        return value
    if width > bits:
        return z3.Extract(bits - 1, 0, value)
    return (z3.SignExt if signed else z3.ZeroExt)(bits - width, value)


def truth(value):
    return value != 0


def bit(value, bits):
    return z3.If(value, z3.BitVecVal(1, bits), z3.BitVecVal(0, bits))


class QueryEngine:
    """Exact SAT decisions owned by one proof, never artifact/approval cache."""
    def __init__(self, deadline):
        self.deadline = deadline
        self.decisions = {}

    def __call__(self, condition, *, phase):
        return query(condition, deadline=self.deadline, _decisions=self.decisions, phase=phase)


def query(condition, *, deadline=None, _decisions=None, phase='standalone'):
    from .verification_session import span
    remaining = SOLVER_MS if deadline is None else int((deadline - time.monotonic()) * 1000)
    if remaining <= 0: raise Unsupported('L1_RELATION_TIME_BUDGET_EXCEEDED')
    # Z3 AST identity includes declaration sorts and context, unlike SMT text
    # with undeclared symbol names. Retain the AST to prevent ID recycling.
    condition = z3.simplify(condition)
    text = condition.sexpr()
    key = (condition.ctx, condition.get_id())
    remaining = SOLVER_MS if deadline is None else int((deadline - time.monotonic()) * 1000)
    if remaining <= 0: raise Unsupported('L1_RELATION_TIME_BUDGET_EXCEEDED')
    if _decisions is not None and key in _decisions:
        with span('l1.solver.exact-decision-reuse'): return _decisions[key][1]
    solver = z3.Solver(ctx=condition.ctx)
    solver.set(timeout=min(SOLVER_MS, remaining), random_seed=0)
    solver.add(condition)
    with span('l1.solver.check.' + phase): result = solver.check()
    if result == z3.unknown:
        exc = Unsupported('L1_RELATION_SOLVER_UNKNOWN')
        exc.solver_diagnostic = {'phase':phase, 'reasonUnknown':solver.reason_unknown(),
                                 'conditionIdentity':identity({'expression':solver.to_smt2()})}
        raise exc
    decision = result == z3.sat
    if _decisions is not None and len(_decisions) < 1024 and len(text) <= 4096:
        _decisions[key] = (condition,decision)
    return decision


def integer_op(op, args, bits):
    """Typed P-code bitvector operations, including alias-sensitive subpieces."""
    a = args[0] if args else None
    b = args[1] if len(args) > 1 else None
    if op == 'COPY': return fit(a, bits)
    if op == 'INT_ZEXT': return fit(a, bits)
    if op == 'INT_SEXT': return fit(a, bits, signed=True)
    if op == 'SUBPIECE':
        if not z3.is_bv_value(b): raise Unsupported('L1_SYMBOLIC_SUBPIECE')
        shift = b.as_long() * 8
        if shift >= a.size(): raise Unsupported('L1_SUBPIECE_RANGE')
        return fit(z3.LShR(a, shift), bits)
    if op == 'PIECE': return fit(z3.Concat(*args), bits)
    if op == 'INT_NEGATE': return fit(~a, bits)
    if op == 'INT_2COMP': return fit(-a, bits)
    if op in ('INT_ADD', 'INT_SUB', 'INT_MULT', 'INT_AND', 'INT_OR', 'INT_XOR'):
        a, b = fit(a, bits), fit(b, bits)
        return {'INT_ADD': lambda: a + b, 'INT_SUB': lambda: a - b,
                'INT_MULT': lambda: a * b, 'INT_AND': lambda: a & b,
                'INT_OR': lambda: a | b, 'INT_XOR': lambda: a ^ b}[op]()
    if op in ('INT_LEFT', 'INT_RIGHT', 'INT_SRIGHT'):
        # The shift-count width is independent of the data width in P-code.
        # Never truncate a large count before testing it against the width.
        count_bits = max(a.size(), b.size(), 8)
        too_large = z3.UGE(fit(b, count_bits), a.size())
        count = fit(b, a.size())
        shifted = (a << count if op == 'INT_LEFT' else
                   z3.LShR(a, count) if op == 'INT_RIGHT' else a >> count)
        saturated = (z3.If(a < 0, z3.BitVecVal(-1, a.size()), z3.BitVecVal(0, a.size()))
                     if op == 'INT_SRIGHT' else z3.BitVecVal(0, a.size()))
        return fit(z3.If(too_large, saturated, shifted), bits)
    comparisons = {
        'INT_EQUAL': lambda: a == b, 'INT_NOTEQUAL': lambda: a != b,
        'INT_LESS': lambda: z3.ULT(a, b), 'INT_LESSEQUAL': lambda: z3.ULE(a, b),
        'INT_SLESS': lambda: a < b, 'INT_SLESSEQUAL': lambda: a <= b,
        'INT_CARRY': lambda: z3.ULT(a + b, a),
        'INT_SCARRY': lambda: z3.And((a < 0) == (b < 0), (a + b < 0) != (a < 0)),
        'INT_SBORROW': lambda: z3.And((a < 0) != (b < 0), (a - b < 0) != (a < 0)),
        'BOOL_NEGATE': lambda: z3.Not(truth(a)),
        'BOOL_AND': lambda: z3.And(truth(a), truth(b)),
        'BOOL_OR': lambda: z3.Or(truth(a), truth(b)),
        'BOOL_XOR': lambda: z3.Xor(truth(a), truth(b)),
    }
    if op in comparisons: return bit(comparisons[op](), bits)
    if op == 'POPCOUNT':
        return sum((fit(z3.Extract(i, i, a), bits) for i in range(a.size())), z3.BitVecVal(0, bits))
    raise Unsupported('L1_PCODE_SEMANTICS_UNSUPPORTED:' + op)


@dataclass
class State:
    prefix: str
    values: dict
    initial: dict
    allowed: set
    stack: dict
    whole: dict
    public: dict = field(default_factory=dict)
    initialized: dict = field(default_factory=dict)

    def fork(self):
        return State(self.prefix, dict(self.values), self.initial, self.allowed, dict(self.stack), dict(self.whole), dict(self.public), dict(self.initialized))

    def read(self, var):
        space, offset, size = var['space'], var['offset'], var['size']
        if space == 'const': return z3.BitVecVal(offset, size * 8)
        if space not in ('register', 'unique') or not 0 < size <= 32:
            raise Unsupported('L1_VARSPACE_OR_WIDTH_UNSUPPORTED')
        if (space, offset, size) in self.whole: return self.whole[(space, offset, size)]
        parts = []
        for index in range(size):
            key = (space, offset + index)
            if key not in self.values:
                if space == 'unique':
                    raise Unsupported('L1_UNDEFINED_INSTRUCTION_TEMPORARY')
                if key not in self.initial:
                    self.initial[key] = z3.BitVec(self.prefix + ':' + str(key), 8)
                self.values[key] = self.initial[key]
            parts.append(self.values[key])
        result = z3.simplify(z3.Concat(*reversed(parts))) if size > 1 else parts[0]
        self.whole[(space, offset, size)] = result
        return result

    def write(self, var, value):
        space, offset, size = var['space'], var['offset'], var['size']
        if space not in ('register', 'unique') or not 0 < size <= 32:
            raise Unsupported('L1_OUTPUT_SPACE_OR_WIDTH_UNSUPPORTED')
        if space == 'register' and any(offset + i not in self.allowed for i in range(size)):
            raise Unsupported('L1_UNMODELLED_MACHINE_STATE_WRITE')
        value = fit(value, size * 8)
        self.whole = {k: v for k, v in self.whole.items()
                      if k[0] != space or k[1] + k[2] <= offset or offset + size <= k[1]}
        self.whole[(space, offset, size)] = value
        for i in range(size): self.values[(space, offset + i)] = z3.Extract(i * 8 + 7, i * 8, value)


def interface_supported(interface, object_contract=None):
    if (not isinstance(interface, dict) or interface.get('profile') != 'fixed-default-C-scalar-pointer-LP64.v1'
            or len(interface.get('parameters', [])) > 32
            or any(not (p.get('kind') == 'integer' and p.get('bits') == 64
                           or p.get('kind') == 'pointer' and p.get('bits') in (8, 16, 32, 64))
                   for p in interface.get('parameters', []))
            or not (interface.get('return', {}).get('kind') == 'void'
                    or interface.get('return', {}).get('kind') == 'integer'
                    and interface['return'].get('bits') == 64)):
        raise Unsupported('L1_REGISTER_INTEGER64_FUNCTION_DOMAIN_REQUIRED')
    if any(p['kind'] == 'pointer' for p in interface['parameters']):
        if object_contract is None:
            raise Unsupported('L1_TYPED_OBJECT_ENTRY_CONTRACT_REQUIRED')
        from .l1_object_memory import validate
        validate(object_contract, interface)
    elif object_contract is not None:
        from .l1_object_memory import validate, SCHEMA_V2, SCHEMA_V3
        if object_contract.get('schemaVersion') not in (SCHEMA_V2,SCHEMA_V3):
            raise Unsupported('L1_OBJECT_CONTRACT_WITHOUT_POINTER_PARAMETERS')
        validate(object_contract, interface)


def execute(facts, arguments, continuation, side, *, deadline=None, interface=None, object_contract=None, _engine=None):
    import pypcode
    engine = _engine or QueryEngine(deadline)
    def feasible(condition): return engine(condition, phase=side + '-execution')
    machine = facts['machine']
    if machine not in (62, 243) or not facts['linearByteDecodeComplete'] or facts['relocations']:
        raise Unsupported('L1_COMPLETE_RELOCATION_FREE_REGION_REQUIRED')
    if facts.get('declaredFunctionBoundaryContradicted') or facts.get('otherFunctionEntriesInRegion'):
        raise Unsupported('L1_UNAMBIGUOUS_FUNCTION_REGION_REQUIRED')
    context = pypcode.Context(inventory.LANGUAGES[machine])
    def reg(name):
        v = context.registers[name]
        return {'space': 'register', 'offset': v.offset, 'size': v.size}
    model = facts['machineRegisterModel']
    if model is None: raise Unsupported('L1_REGISTER_MODEL_REQUIRED')
    names = [r['registerName'] for r in model['registers']]
    if machine == 62: names += ['CF', 'PF', 'AF', 'ZF', 'SF', 'OF', 'DF']
    allowed = {reg(n)['offset'] + i for n in names for i in range(reg(n)['size'])}
    state = State(side, {}, {}, allowed, {}, {})
    saved = {r['registerName']: state.read(r) for r in model['registers'] if r['calleeSaved']}
    stack_name = model['stackName']; entry_sp = z3.BitVec(side + ':entry-sp', 64)
    state.write(reg(stack_name), entry_sp)
    arg_names = ['RDI', 'RSI', 'RDX', 'RCX', 'R8', 'R9'] if machine == 62 else ['a' + str(i) for i in range(8)]
    caller_start = 8 if machine == 62 else 0
    caller_end = caller_start + max(0, len(arguments) - len(arg_names)) * 8
    memory = None
    if object_contract is not None:
        from .l1_object_memory import Memory
        memory = Memory(object_contract, interface, side, entry_sp, caller_end, arguments, feasible)
        state.public = dict(memory.initial)
        state.initialized = dict(memory.initialized)
        arguments = [memory.argument(i) if p['kind'] == 'pointer' else arguments[i]
                     for i, p in enumerate(interface['parameters'])]
    caller_bytes = {}
    for index, value in enumerate(arguments):
        if index < len(arg_names):
            state.write(reg(arg_names[index]), value)
        else:
            offset = caller_start + (index - len(arg_names)) * 8
            for i in range(8): caller_bytes[offset+i] = z3.Extract(i*8+7, i*8, value)
    if machine == 243:
        state.write(reg('ra'), continuation)
    else:
        state.write(reg('DF'), z3.BitVecVal(0, 8))
    assumptions = z3.And((entry_sp & 15) == (8 if machine == 62 else 0),
                         (continuation & 1) == 0 if machine == 243 else z3.BoolVal(True))
    if memory is not None: assumptions = z3.And(assumptions, memory.assumptions)
    if not feasible(assumptions): raise Unsupported('L1_ENTRY_CONTRACT_UNSATISFIABLE')
    def reserved_load_check(output, state, path):
        if machine != 243 or output['space'] != 'register': return
        for name in ('gp', 'tp'):
            reserved = reg(name)
            if (output['offset'] < reserved['offset'] + reserved['size']
                    and reserved['offset'] < output['offset'] + output['size']
                    and feasible(z3.And(assumptions, path, state.read(reserved) != saved[name]))):
                raise Unsupported('L1_RESERVED_REGISTER_PUBLIC_LOAD_CLOBBER')
    instructions = facts['instructions']
    positions = {r['address']: i for i, r in enumerate(instructions)}
    if not instructions: raise Unsupported('L1_EMPTY_MACHINE_REGION')
    pending = [(0, 0, state, z3.BoolVal(True), {})]
    returns = []; effects = []; steps = 0
    private_bytes = 0
    while pending:
        ins_index, op_index, state, path, visited = pending.pop()
        steps += 1
        if steps > MAX_STEPS or len(pending) + len(returns) > MAX_PATHS:
            raise Unsupported('L1_RELATION_PATH_BUDGET_EXCEEDED')
        if not feasible(z3.And(assumptions, path)): continue
        node = (ins_index, op_index)
        if visited.get(node, 0) >= MAX_LOOP_VISITS: raise Unsupported('L1_LOOP_INVARIANT_REQUIRED')
        visited = dict(visited); visited[node] = visited.get(node, 0) + 1
        if ins_index >= len(instructions): raise Unsupported('L1_FUNCTION_FALLTHROUGH')
        operations = instructions[ins_index]['structuredPcode']
        if op_index == len(operations):
            state = state.fork()
            state.values = {k: v for k, v in state.values.items() if k[0] != 'unique'}
            state.whole = {k: v for k, v in state.whole.items() if k[0] != 'unique'}
            pending.append((ins_index + 1, 0, state, path, visited)); continue
        op = operations[op_index]; code = op['opcode']; inputs = op['inputs']
        def target(var):
            if var['space'] == 'const':
                offset = var['offset']; bits = var['size'] * 8
                if offset >= 1 << (bits - 1): offset -= 1 << bits
                dest = op_index + offset
                if not 0 <= dest <= len(operations): raise Unsupported('L1_LOCAL_BRANCH_OUTSIDE_INSTRUCTION')
                return ins_index, dest
            if var['space'] != 'ram' or var['offset'] not in positions:
                raise Unsupported('L1_NONLOCAL_BRANCH_EFFECT_REQUIRED')
            return positions[var['offset']], 0
        if code in ('BRANCH', 'CBRANCH'):
            dest = target(inputs[0])
            branch_state = state.fork()
            if dest[0] != ins_index:
                branch_state.values = {k: v for k, v in branch_state.values.items() if k[0] != 'unique'}
                branch_state.whole = {k: v for k, v in branch_state.whole.items() if k[0] != 'unique'}
            if code == 'BRANCH': pending.append((*dest, branch_state, path, visited))
            else:
                condition = truth(state.read(inputs[1]))
                pending.append((*dest, branch_state, z3.And(path, condition), visited))
                pending.append((ins_index, op_index + 1, state, z3.And(path, z3.Not(condition)), visited))
            continue
        if code == 'RETURN':
            address = state.read(inputs[0])
            postconditions = [address == continuation,
                state.read(reg(stack_name)) == entry_sp + (8 if machine == 62 else 0)]
            postconditions += [state.read(reg(n)) == value for n, value in saved.items()]
            if machine == 62: postconditions.append(state.read(reg('DF')) == 0)
            if feasible(z3.And(assumptions, path, z3.Not(z3.And(*postconditions)))):
                return {'abiFailure': True, 'returns': [], 'assumptions': assumptions}
            returns.append((path, z3.BitVecVal(0, 64) if interface and interface['return']['kind'] == 'void'
                            else state.read(reg('RAX' if machine == 62 else 'a0'))))
            if memory is not None: memory.initialized_exit(state.initialized, z3.And(assumptions,path), feasible)
            if memory is not None and memory.preservation_counterexample(state.public,z3.And(assumptions,path),feasible):
                return {'abiFailure':False,'contractFailure':True,'returns':[],'assumptions':assumptions}
            effects.append((path, dict(state.public)))
            continue
        if code in ('LOAD', 'STORE'):
            address = state.read(inputs[1])
            width = op['output']['size'] if code == 'LOAD' else inputs[2]['size']
            offset = z3.simplify(address - entry_sp)
            current = z3.simplify(state.read(reg(stack_name)) - entry_sp)
            if inputs[0] != {'addressSpace': 'ram'}:
                raise Unsupported('L1_PUBLIC_MEMORY_OBJECT_CONTRACT_REQUIRED')
            if not z3.is_bv_value(offset):
                if memory is None: raise Unsupported('L1_PUBLIC_MEMORY_OBJECT_CONTRACT_REQUIRED')
                name, index = memory.access(address, width, z3.And(assumptions, path), feasible, write=code == 'STORE')
                if code == 'STORE':
                    value = state.read(inputs[2]); array = state.public[name]
                    for i in range(width): array = z3.Store(array, index+i, z3.Extract(i*8+7, i*8, value))
                    state.public[name] = array
                    for i in range(width): state.initialized[name] = z3.Store(state.initialized[name],index+i,True)
                else:
                    memory.initialized_access(state.initialized,name,index,width,z3.And(assumptions,path),feasible)
                    parts = [z3.Select(state.public[name], index+i) for i in range(width)]
                    state.write(op['output'], z3.Concat(*reversed(parts)) if width > 1 else parts[0])
                if code == 'LOAD': reserved_load_check(op['output'], state, path)
                pending.append((ins_index, op_index + 1, state, path, visited)); continue
            offset = offset.as_signed_long()
            if code == 'LOAD' and width in (1, 2, 4, 8) and all(offset+i in caller_bytes for i in range(width)):
                if feasible(z3.And(assumptions, path, (address & (width - 1)) != 0)):
                    raise Unsupported('L1_CALLER_ARGUMENT_ALIGNMENT_UNPROVED')
                parts = [caller_bytes[offset+i] for i in range(width)]
                state.write(op['output'], z3.Concat(*reversed(parts)) if width > 1 else parts[0])
                reserved_load_check(op['output'], state, path)
                pending.append((ins_index, op_index + 1, state, path, visited)); continue
            if machine == 62 and code == 'LOAD' and offset == 0 and width == 8:
                state.write(op['output'], continuation)
            else:
                # The current allocated frame, plus AMD64's ABI red zone.
                # Return slots/caller storage may never be overwritten.
                if (not z3.is_bv_value(current) or width not in (1, 2, 4, 8)
                        or not -MAX_STACK_BYTES <= offset < offset + width <= 0
                        or offset < current.as_signed_long() - (128 if machine == 62 else 0)
                        or feasible(z3.And(assumptions, path, (address & (width - 1)) != 0))):
                    raise Unsupported('L1_PRIVATE_STACK_BOUNDS_OR_ALIGNMENT_REQUIRED')
                private_bytes = max(private_bytes, -offset)
                if code == 'STORE':
                    value = state.read(inputs[2])
                    for i in range(width): state.stack[offset+i] = z3.Extract(i*8+7, i*8, value)
                else:
                    # Untouched private bytes are not silently initialized.
                    # Their values are independent between ISAs and paths.
                    parts = []
                    for i in range(width):
                        key = ('private-stack', offset+i)
                        if key not in state.initial:
                            state.initial[key] = z3.BitVec(side + ':private-stack:' + str(offset+i), 8)
                        parts.append(state.stack.get(offset+i, state.initial[key]))
                    state.write(op['output'], z3.Concat(*reversed(parts)) if width > 1 else parts[0])
        else:
            if code in ('CALL', 'CALLIND', 'BRANCHIND', 'CALLOTHER'):
                raise Unsupported('L1_CALL_MEMORY_OR_ENVIRONMENT_CONTRACT_REQUIRED:' + code)
            if op['output'] is None: raise Unsupported('L1_PCODE_OUTPUT_REQUIRED:' + code)
            state.write(op['output'], integer_op(code, [state.read(v) for v in inputs], op['output']['size'] * 8))
        if machine == 243 and op['output'] is not None and op['output']['space'] == 'register':
            # gp/tp are unallocatable, including across intermediate states.
            # Merely restoring them at return is insufficient for the ABI.
            output = op['output']
            for name in ('gp', 'tp'):
                reserved = reg(name)
                if (output['offset'] < reserved['offset'] + reserved['size']
                        and reserved['offset'] < output['offset'] + output['size']
                        and feasible(z3.And(assumptions, path, state.read(reserved) != saved[name]))):
                    return {'abiFailure': True, 'returns': [], 'assumptions': assumptions}
        pending.append((ins_index, op_index + 1, state, path, visited))
    if not returns or feasible(z3.And(assumptions, z3.Not(z3.Or(*(p for p, _ in returns))))):
        raise Unsupported('L1_TOTAL_RETURN_COVERAGE_UNPROVED')
    return {'abiFailure': False, 'returns': returns, 'assumptions': assumptions,
            'requiredPrivateStackBytes': private_bytes, 'effects': effects, 'memory': memory}


def prove(source_facts, target_facts, interface, *, object_contract=None):
    """A checked function theorem, never a whole-project or runtime assertion."""
    result = {'schemaVersion': 'riscv2x86.integer-function-relation.v2',
        'scope': 'all-declared-inputs-under-explicit-fixed-C-ABI-object-private-stack-and-SLEIGH-contract',
        'status': 'inconclusive', 'reasonCodes': [],
        'functionRelationVerified': False, 'entryExitAndPreservationVerified': False,
        'publicMemoryEffectsAbsent': False, 'allInputBitPatternsChecked': False,
        'naturalRunImageIdentityVerified': False, 'programEquivalenceProved': False,
        'canonicalInstructionExecutionVerified': False, 'semanticApproval': False}
    result['entryContract'] = {
        'argumentBits': 64, 'stackAlignmentBytes': 16,
        'objectContract': object_contract,
        'requiresDeclaredCallerStackArgumentsValidAndReadOnly': True,
        'requiresPublicObjectsLiveAndDisjointFromPrivateStackAndCode': object_contract is not None,
        'initializationReadBeforeWriteChecked': object_contract is not None,
        'loopPolicy': 'complete-feasible-path-exhaustion-or-inconclusive-never-bounded-no-counterexample',
        'loopVisitBudget': MAX_LOOP_VISITS,
        'publicMemoryRelation': 'final-byte-state-only-not-volatile-atomic-or-concurrent-traces',
        'sourceEntrySpResidue': 8 if source_facts['machine'] == 62 else 0,
        'targetEntrySpResidue': 8 if target_facts['machine'] == 62 else 0,
        'continuationsRelatedByControlRoleNotEqualAddresses': True,
        'requiresValidReturnContinuationAndAmd64ReturnSlot': True,
        'requiresPrivateStackStorageValidAndDisjointFromCallerAndCode': True,
        'asynchronousAndMicroarchitecturalEffectsClaimed': False}
    try:
        deadline = time.monotonic() + PROOF_SECONDS
        engine = QueryEngine(deadline)
        interface_supported(interface, object_contract)
        args = [z3.BitVec('argument:' + str(i), 64) for i in range(len(interface['parameters']))]
        pairs = []
        for side, facts in (('source', source_facts), ('target', target_facts)):
            # Return addresses are related as continuations, not equal bytes
            # across ISAs. Independent symbols prevent accepting address leaks.
            continuation = z3.BitVec(side + ':valid-return-continuation', 64)
            outcome = execute(facts, args, continuation, side, deadline=deadline, interface=interface, object_contract=object_contract, _engine=engine)
            if outcome['abiFailure']:
                result.update(status='failed', reasonCodes=['L1_FUNCTION_ABI_COUNTEREXAMPLE:' + side])
                result['relationIdentity'] = identity(result)
                return result
            if outcome.get('contractFailure'):
                result.update(status='failed',reasonCodes=['L1_FUNCTION_PRESERVATION_COUNTEREXAMPLE:'+side])
                result['relationIdentity']=identity(result)
                return result
            pairs.append(outcome)
        a, b = pairs
        mismatch = z3.Or(*(z3.And(pa, pb, va != vb)
                          for pa, va in a['returns'] for pb, vb in b['returns']))
        if object_contract is not None:
            memory = a['memory']
            index = z3.BitVec('observable-byte-index',64)
            mismatch = z3.Or(mismatch, *(z3.And(pa,pb,memory.observed(name,index),
                z3.Select(ma[name],index) != z3.Select(mb[name],index))
                for pa,ma in a['effects'] for pb,mb in b['effects'] for name in ma
                if memory.objects[name].get('observable',True)))
        if engine(z3.And(a['assumptions'], b['assumptions'], mismatch), phase='final-relation'):
            result.update(status='failed', reasonCodes=['L1_FUNCTION_VALUE_COUNTEREXAMPLE'])
        else:
            result.update(status='verified', functionRelationVerified=True,
                          entryExitAndPreservationVerified=True,
                          publicMemoryEffectsAbsent=object_contract is None, allInputBitPatternsChecked=object_contract is None,
                          declaredInputDomainChecked=True, publicObjectFinalBytesVerified=object_contract is not None
                              and a['memory'].regions is None)
            if object_contract is not None and a['memory'].regions is not None:
                result.update(declaredRegionEffectsVerified=True,preservationRegionsVerified=True)
        result['returnPathCounts'] = [len(a['returns']), len(b['returns'])]
        result['requiredPrivateStackBytes'] = [a['requiredPrivateStackBytes'], b['requiredPrivateStackBytes']]
    except Unsupported as exc:
        result['reasonCodes'] = [str(exc)]
        if hasattr(exc,'solver_diagnostic'): result['solverDiagnostic'] = exc.solver_diagnostic
    result['relationIdentity'] = identity(result)
    return result
