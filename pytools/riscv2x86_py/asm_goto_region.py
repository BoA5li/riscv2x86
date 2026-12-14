"""Finite straight-line predicate-region closure over typed canonical ops."""
from .compiler_value_flow import identity
from .pcode_ir import VarKind


class AsmGotoRegionError(ValueError):
    failure_stage = 'asm_goto_region_closure'
    def __init__(self, code, detail):
        super().__init__(detail)
        self.reason_code = code


BINARY_PREDICATES = {
    "INT_EQUAL": "eq", "INT_NOTEQUAL": "ne",
    "INT_SLESS": "signed_lt", "INT_SLESSEQUAL": "signed_le",
    "INT_LESS": "unsigned_lt", "INT_LESSEQUAL": "unsigned_le",
}
PREDICATE_JUMPS = {
    "zero": "je", "nonzero": "jne", "eq": "je", "ne": "jne",
    "signed_lt": "jl", "signed_le": "jle", "unsigned_lt": "jb", "unsigned_le": "jbe",
}
BINARY_CONTRACT = "x86.gnu-att.asm-goto.compare.u32-u64.v1"
PREDICATE_CONTRACTS = {
    kind: f"x86.gnu-att.asm-goto.b{kind}.u32-u64.v1"
    if kind in {"zero", "nonzero"} else BINARY_CONTRACT
    for kind in PREDICATE_JUMPS
}


def predicate_operand_indexes(authority):
    """Return the ordered GNU operand slots from checked source authority."""
    if authority.condition_kind not in PREDICATE_CONTRACTS:
        return ()
    binary = authority.condition_kind in BINARY_PREDICATES.values()
    if binary != (authority.rhs_binding is not None):
        return ()
    bindings = (authority.lhs_binding, authority.rhs_binding) if binary else (authority.lhs_binding,)
    indexes = []
    for binding in bindings:
        if not isinstance(binding, str) or not binding.startswith("operand:"):
            return ()
        number = binding.removeprefix("operand:")
        if not number.isascii() or not number.isdecimal():
            return ()
        indexes.append(int(number))
    return tuple(indexes) if len(set(indexes)) == len(indexes) else ()


def close_predicate_region(blocks, branch):
    """Prove the supported region has no effects outside the predicate slice.

    Cross-block dominance and output definedness need independent contracts;
    a flattened list must never stand in for either of those proofs.
    """
    def reject(code, detail):
        raise AsmGotoRegionError('ASM_GOTO_REGION_' + code, detail)
    if len(blocks) != 1:
        reject('DOMINANCE_AUTHORITY_REQUIRED', 'Only one straight-line predicate block is closed')
    ops = [o for o in blocks[0].ops if o.opcode.upper() != 'IMARK']
    if not ops or ops[-1] is not branch or sum(o.opcode.upper() == 'CBRANCH' for o in ops) != 1:
        reject('EXIT_NOT_FINAL', 'The conditional exit must be unique and final')
    producers, positions = {}, {}
    allowed = {'COPY', 'INT_ZEXT', 'INT_SEXT', 'BOOL_NEGATE', *BINARY_PREDICATES}
    for position, op in enumerate(ops[:-1]):
        if op.opcode.upper() not in allowed or op.output is None:
            reject('EFFECT_UNSUPPORTED', 'Region contains an operation outside the pure predicate vocabulary')
        if op.output.kind is not VarKind.UNIQUE:
            reject('LIVE_WRITE_UNPROVEN', 'Writes outside compiler-independent temporary values need live-out authority')
        if op.output in producers:
            reject('MULTIPLE_DEFINITIONS', 'Temporary has multiple definitions')
        producers[op.output] = op
        positions[id(op)] = position
    positions[id(branch)] = len(ops)-1
    from .pcode_ir import conditional_transfer_from_op
    try:
        transfer = conditional_transfer_from_op(branch)
    except ValueError as exc:
        reject('CONDITIONAL_TRANSFER_INVALID', str(exc))
    visited = set()
    def visit(value, consumer):
        producer = producers.get(value)
        if producer is None:
            if value.kind not in {VarKind.REG, VarKind.CONST}:
                reject('VALUE_UNBOUND', 'Predicate uses an undefined temporary')
            return
        if positions[id(producer)] >= positions[id(consumer)]:
            reject('USE_BEFORE_DEFINITION', 'Predicate definition does not precede use')
        if id(producer) in visited:
            return
        visited.add(id(producer))
        for input_value in producer.inputs:
            visit(input_value, producer)
    visit(transfer.condition, branch)
    if visited != {id(o) for o in ops[:-1]}:
        reject('UNCOVERED_OPERATION', 'Region contains effects outside the proven predicate dependency slice')
    def var(v):
        return {'kind':v.kind.value, 'space':v.space,'offset':v.offset,'size':v.size,'name':v.name}
    payload = {'schemaVersion':'riscv2x86.asm-goto-predicate-region.v1',
        'operations':[{'opcode':o.opcode.upper(),'output':None if o.output is None else var(o.output),
                       'inputs':[var(v) for v in o.inputs]} for o in ops],
        'complete':True,'scope':'single_straight_line_predicate_block'}
    return {**payload,'regionIdentity':identity(payload)}
