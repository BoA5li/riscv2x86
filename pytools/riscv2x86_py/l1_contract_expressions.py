"""Typed mathematical entry predicates over compiler-classified arguments.

This is the symbolic counterpart of the integer subset of native_api_contract
expressions. It does not evaluate C text, execute Python or infer assumptions
from names. Object sizes are mathematical; machine arithmetic stays bitvector.
"""
import z3


def expression(node, arguments, interface, depth=0):
    from .l1_machine_relation import Unsupported
    if depth > 16 or not isinstance(node, dict) or len(node) != 1:
        raise Unsupported('L1_ENTRY_EXPRESSION_INVALID')
    op, value = next(iter(node.items()))
    if op == 'constant':
        if type(value) is not int or not -(2**63) <= value < 2**64:
            raise Unsupported('L1_ENTRY_CONSTANT_INVALID')
        return z3.IntVal(value)
    if op == 'argument':
        if (type(value) is not int or not 0 <= value < len(arguments)
                or interface['parameters'][value]['kind'] != 'integer'):
            raise Unsupported('L1_ENTRY_INTEGER_ARGUMENT_REQUIRED')
        return z3.BV2Int(arguments[value], is_signed=interface['parameters'][value]['signed'])
    if not isinstance(value, list) or not 1 <= len(value) <= 64:
        raise Unsupported('L1_ENTRY_OPERATOR_ARGUMENTS_INVALID')
    args = [expression(n, arguments, interface, depth + 1) for n in value]
    if op in ('all', 'any', 'not'):
        if any(not z3.is_bool(a) for a in args) or op == 'not' and len(args) != 1:
            raise Unsupported('L1_ENTRY_BOOLEAN_OPERANDS_REQUIRED')
        return z3.And(*args) if op == 'all' else z3.Or(*args) if op == 'any' else z3.Not(args[0])
    if len(args) != 2 or any(not z3.is_int(a) for a in args):
        raise Unsupported('L1_ENTRY_INTEGER_OPERANDS_REQUIRED')
    a, b = args
    # Exact lowering ONLY for a typed argument compared with a constant.
    # General mathematical arithmetic below retains non-wrapping Int semantics.
    if op in ('eq','ne','lt','le','gt','ge'):
        left,right = value; comparison = op
        if set(left)=={'constant'} and set(right)=={'argument'}:
            left,right = right,left
            comparison = {'eq':'eq','ne':'ne','lt':'gt','le':'ge','gt':'lt','ge':'le'}[op]
        if set(left)=={'argument'} and set(right)=={'constant'}:
            index = left['argument']; constant = right['constant']; argument = arguments[index]
            signed = interface['parameters'][index]['signed']; bits = argument.size()
            low,high = (-(1 << (bits-1)),(1 << (bits-1))-1) if signed else (0,(1 << bits)-1)
            if constant < low or constant > high:
                checks = {'eq':False,'ne':True,'lt':high < constant,'le':high <= constant,
                          'gt':low > constant,'ge':low >= constant}
                return z3.BoolVal(checks[comparison])
            bound = z3.BitVecVal(constant,bits)
            checks = {'eq':lambda:argument==bound,'ne':lambda:argument!=bound,
                      'lt':lambda:argument<bound if signed else z3.ULT(argument,bound),
                      'le':lambda:argument<=bound if signed else z3.ULE(argument,bound),
                      'gt':lambda:argument>bound if signed else z3.UGT(argument,bound),
                      'ge':lambda:argument>=bound if signed else z3.UGE(argument,bound)}
            return checks[comparison]()
    operations = {'add': lambda: a+b, 'subtract': lambda: a-b, 'multiply': lambda: a*b,
                  'eq': lambda: a == b, 'ne': lambda: a != b, 'lt': lambda: a < b,
                  'le': lambda: a <= b, 'gt': lambda: a > b, 'ge': lambda: a >= b,
                  'min': lambda: z3.If(a < b, a, b), 'max': lambda: z3.If(a > b, a, b)}
    if op not in operations: raise Unsupported('L1_ENTRY_EXPRESSION_UNSUPPORTED:' + op)
    return operations[op]()
