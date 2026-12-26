"""Prove the narrow C data flow around one local read-modify-write.

The export pointer is never an address witness for the atomic operation.
"""
from .compiler_continuation_sites import _inert_prefix
from .compiler_memory_signature import type_fact
from .l3_trace_support import identity


def scope(node, fn, resolve, extent, operands, direct):
    sig = fn.get('compilerMemoryCallSignature')
    if not sig or node.get('variadic') or node.get('storageClass') == 'static':
        return None
    children = node.get('inner', [])
    params = [x for x in children if x.get('kind') == 'ParmVarDecl']
    bodies = [x for x in children if x.get('kind') == 'CompoundStmt']
    if len(bodies) != 1 or len(params) != 3 or any(p.get('inner') for p in params):
        return None
    statements = _inert_prefix(node, bodies[0].get('inner', []), resolve)
    if len(statements) < 4 or [x.get('kind') for x in statements[-3:]] != [
            'GCCAsmStmt', 'BinaryOperator', 'ReturnStmt']:
        return None
    asm, store, ret = statements[-3:]
    if store.get('opcode') != '=' or len(store.get('inner', [])) != 2 or not extent(asm):
        return None
    lhs, rhs = store['inner']
    if lhs.get('kind') != 'UnaryOperator' or lhs.get('opcode') != '*' or len(lhs.get('inner', [])) != 1:
        return None
    if len(ret.get('inner', [])) != 1:
        return None
    types = sig['parameters']
    if len(types) != 3 or sig['result'] != type_fact('unsigned long'):
        return None
    ids = [x.get('id') for x in params]
    if not all(ids) or len(set(ids)) != 3:
        return None
    out = direct(lhs['inner'][0])
    if out not in ids:
        return None
    output = ids.index(out)
    for i, p in enumerate(types):
        if {k:v for k,v in p.items() if k != 'declarationIdentity'} != type_fact(
                'unsigned long *' if i == output else 'unsigned long'):
            return None

    def canonical(n):
        t = n.get('type') or {}
        return ' '.join(resolve(t.get('desugaredQualType') or t.get('qualType') or '').split())

    def converted(expr, target):
        # An intermediate narrower or signed cast changes the recovered value.
        while expr.get('kind') in ('CStyleCastExpr', 'ImplicitCastExpr', 'ParenExpr'):
            cast = expr.get('castKind')
            if expr.get('kind') != 'ParenExpr' and cast not in ('IntegralCast','LValueToRValue','NoOp'):
                return None
            if cast == 'IntegralCast' and canonical(expr) != target:
                return None
            if len(expr.get('inner', [])) != 1:
                return None
            expr = expr['inner'][0]
        return direct(expr)

    locals_ = {}
    for stmt in statements[:-3]:
        if stmt.get('kind') != 'DeclStmt' or not stmt.get('inner'):
            return None
        for d in stmt['inner']:
            key = d.get('id')
            if (d.get('kind') != 'VarDecl' or not key or key in locals_ or key in ids
                    or d.get('storageClass') or canonical(d) not in ('unsigned int','unsigned long')):
                return None
            locals_[key] = d
    obj = converted(rhs, 'unsigned long')
    old = direct(ret['inner'][0])
    if obj not in locals_ or old not in locals_ or obj == old:
        return None
    if any(d.get('inner') or canonical(d) != 'unsigned long' for k,d in locals_.items() if k != obj):
        return None
    init = locals_[obj].get('inner', [])
    if len(init) != 1:
        return None
    typ = canonical(locals_[obj])
    seed = converted(init[0], typ)
    if seed not in ids or seed == out:
        return None
    value, = set(ids) - {seed,out}
    slots = [direct(x) for x in operands(asm)]
    if len(slots) != len(locals_)+1 or set(slots) != set(locals_) | {value}:
        return None
    boundary = fn['l2OperandBoundary']
    stable = boundary['asmOperandDeclarationIds']
    if (len(stable) != len(slots) or not all(stable) or len(set(stable)) != len(slots)
            or stable[slots.index(old)] != boundary.get('returnDeclarationId')
            or stable[slots.index(value)] != types[ids.index(value)]['declarationIdentity']):
        return None
    body = dict(schemaVersion='riscv2x86.local-rmw-scope.v1', sourceDigest=fn['sourceDigest'],
                functionIdentity=fn['functionId'], signature=sig['factsIdentity'],
                asmBegin=extent(asm)[0], asmEnd=extent(asm)[1], objectWidth=type_fact(typ)['widthBits'],
                objectDeclaration=stable[slots.index(obj)], addressOperand=slots.index(obj),
                oldOperand=slots.index(old), valueOperand=slots.index(value),
                initialParameter=ids.index(seed), valueParameter=ids.index(value), exportParameter=output)
    return dict(body, scopeIdentity=identity(body))
