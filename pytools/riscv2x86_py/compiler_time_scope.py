"""Bounded AST observation scope, independent of asm spelling and case names."""
from .semantic_content import semantic_identity

SCHEMA='riscv2x86.compiler-time-return-scope.v1'


TYPED = 'riscv2x86.compiler-time-return-scope.v2'
DIRECT = 'u64-inert-parameters-one-local-one-asm-direct-return'
RESULTS = ('unsigned long', 'unsigned long long')
INTEGERS = RESULTS + ('int', 'unsigned int', 'long', 'long long')
PARAMETERS = INTEGERS + tuple(t + ' *' for t in INTEGERS)


def observer_signature(scope):
    if scope is None:
        return 'uint64_t', []
    if not isinstance(scope, dict) or scope.get('scopeIdentity') != semantic_identity(
            {k:v for k,v in scope.items() if k != 'scopeIdentity'}):
        raise ValueError('TIME_FUNCTION_SCOPE_INVALID')
    if (scope.get('schemaVersion') == SCHEMA and
            scope.get('scope') == 'u64-no-parameters-one-local-one-asm-direct-return'
            and 'returnType' not in scope and 'parameterTypes' not in scope):
        return 'uint64_t', []
    params = scope.get('parameterTypes')
    if (scope.get('schemaVersion') != TYPED or scope.get('scope') != DIRECT
            or scope.get('returnType') not in RESULTS or not isinstance(params, list)
            or len(params) > 4 or any(t not in PARAMETERS for t in params)):
        raise ValueError('TIME_FUNCTION_SCOPE_INVALID')
    return scope['returnType'], params


def _discard_parameter(stmt, ids):
    if stmt.get('kind') != 'CStyleCastExpr' or stmt.get('castKind') != 'ToVoid':
        return False
    while True:
        children = stmt.get('inner', [])
        if len(children) != 1:
            return False
        stmt = children[0]
        if stmt.get('kind') == 'DeclRefExpr':
            decl = stmt.get('referencedDecl', {})
            return decl.get('kind') == 'ParmVarDecl' and decl.get('id') in ids
        if not (stmt.get('kind') == 'ParenExpr' or
                (stmt.get('kind') == 'ImplicitCastExpr' and
                 stmt.get('castKind') in ('LValueToRValue', 'NoOp'))):
            return False


def time_return_scope(function, *, source_digest, function_identity, source_range,
                      type_resolver=str):
    from .automatic_batch_cli import _asm_output_identity, _decl_identity
    nodes = function.get('inner', [])
    if (function.get('variadic') or function.get('storageClass') == 'static'
            or function.get('inline') or function.get('mangledName',function.get('name')) != function.get('name')
            or any(n.get('kind') not in ('ParmVarDecl','CompoundStmt') for n in nodes)):
        return None
    params = [n for n in nodes if n.get('kind') == 'ParmVarDecl']
    ids = {n.get('id') for n in params}
    qualified = function.get('type', {}).get('qualType', '')
    result = type_resolver(qualified.split(' (', 1)[0])
    types = [type_resolver(n.get('type', {}).get('qualType', '')) for n in params]
    if (not qualified.endswith(')') or result not in RESULTS or len(params) > 4
            or len(ids) != len(params) or None in ids or any(n.get('inner') for n in params)
            or any(t not in PARAMETERS for t in types)):
        return None
    bodies=[x for x in function.get('inner',[]) if x.get('kind')=='CompoundStmt']
    if len(bodies)!=1:return None
    statements=bodies[0].get('inner',[])
    if not all(_discard_parameter(stmt, ids) for stmt in statements[:-3]):
        return None
    statements = statements[-3:]
    if [x.get('kind') for x in statements]!=['DeclStmt','GCCAsmStmt','ReturnStmt']:return None
    declarations=statements[0].get('inner',[])
    if len(declarations)!=1 or declarations[0].get('kind')!='VarDecl' or declarations[0].get('inner'):
        return None
    declaration=declarations[0];typ=declaration.get('type',{})
    if declaration.get('storageClass') or type_resolver(typ.get('desugaredQualType',typ.get('qualType',''))) != result:
        return None
    asm=statements[1]
    if asm.get('isAsmGoto') or len(asm.get('inner', [])) != 1:return None
    children=statements[2].get('inner',[])
    if len(children)!=1:return None
    returned=children[0]
    while returned.get('kind') in {'ImplicitCastExpr','ParenExpr'}:
        if returned.get('kind')=='ImplicitCastExpr' and returned.get('castKind') not in {'LValueToRValue','NoOp'}:
            return None
        inner=returned.get('inner',[])
        if len(inner)!=1:return None
        returned=inner[0]
    if returned.get('kind')!='DeclRefExpr':return None
    if not declaration.get('id') or _asm_output_identity(asm)!=declaration['id'] or _decl_identity(children[0])!=declaration['id']:
        return None
    extent=source_range(asm)
    if extent is None:return None
    payload={'schemaVersion':TYPED,'sourceDigest':source_digest,'functionIdentity':function_identity,
        'functionSymbol':function.get('name'),'asmBegin':extent[0],'asmEnd':extent[1],
        'scope':DIRECT,'returnType':result,'parameterTypes':types}
    return {**payload,'scopeIdentity':semantic_identity(payload)}


def validate_scope(value, fragment, source_digest):
    from .compiler_instruction_sync_scope import validate_scope as sync_scope
    # Reuse the common source/function/range join, keeping distinct schemas.
    if not isinstance(value, dict):
        raise ValueError('TIME_FUNCTION_SCOPE_INVALID')
    observer_signature(value)
    proxy = {k:v for k,v in value.items() if k not in ('returnType', 'parameterTypes')}
    proxy['schemaVersion']='riscv2x86.compiler-instruction-sync-scope.v1'
    proxy['scope']='void_no_parameters_sole_asm_optional_void_return'
    proxy['scopeIdentity']=semantic_identity({k:v for k,v in proxy.items() if k!='scopeIdentity'})
    sync_scope(proxy,fragment,source_digest)
    if (fragment.get('inputs') or len(fragment.get('outputs',[]))!=1
            or fragment['outputs'][0].get('constraint')!='=r' or not fragment.get('isVolatile')
            or fragment.get('clobbers')):
        raise ValueError('TIME_FUNCTION_SHELL_UNSUPPORTED')
    return value
