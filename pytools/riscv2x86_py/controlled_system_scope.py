"""Compiler AST scope for the bounded SYSTEM function observer."""
import json
from pathlib import Path
import subprocess
from .semantic_content import semantic_identity
from .system_instruction_ingress import digest


def _entry(root, function, body, error):
    """One event, optionally surrounded by inert discards and a direct u64 return."""
    nodes = function.get('inner', [])
    statements = body.get('inner', [])
    signature = function.get('type', {}).get('qualType', '')
    if signature in ('void (void)', 'void ()'):
        if len(statements) != 1 or any(n.get('kind') != 'CompoundStmt' for n in nodes):
            raise ValueError(error)
        return statements[0], None
    from .automatic_batch_cli import _compiler_type_alias_resolver
    from .compiler_time_scope import PARAMETERS, RESULTS, _discard_parameter
    resolve = _compiler_type_alias_resolver(root)
    params = [n for n in nodes if n.get('kind') == 'ParmVarDecl']
    ids = [p.get('id') for p in params]
    types = [resolve(p['type']['qualType']) for p in params]
    result = resolve(signature.split(' (', 1)[0])
    if (function.get('variadic') or function.get('inline') or function.get('storageClass') == 'static'
            or any(n.get('kind') not in ('ParmVarDecl', 'CompoundStmt') for n in nodes)
            or any(p.get('inner') for p in params) or not 1 <= len(params) <= 4
            or not all(ids) or len(set(ids)) != len(ids)
            or result not in RESULTS or any(t not in PARAMETERS for t in types)
            or len(statements) < 2 or statements[-1].get('kind') != 'ReturnStmt'
            or any(not _discard_parameter(s, ids) for s in statements[:-2])):
        raise ValueError(error)
    ret = statements[-1]
    while True:
        children = ret.get('inner', [])
        if len(children) != 1:
            raise ValueError(error)
        ret = children[0]
        if ret.get('kind') == 'DeclRefExpr':
            break
        if not (ret.get('kind') == 'ParenExpr' or
                (ret.get('kind') == 'ImplicitCastExpr' and ret.get('castKind') == 'LValueToRValue')):
            raise ValueError(error)
    decl = ret.get('referencedDecl', {})
    if decl.get('kind') != 'ParmVarDecl' or decl.get('id') not in ids:
        raise ValueError(error)
    index = ids.index(decl['id'])
    if types[index] != result:
        raise ValueError(error)
    return statements[-2], dict(parameterTypes=types, returnParameter=index, returnType=result)


def observer_call(symbol, abi):
    if abi is None:
        return symbol + '();'
    from .compiler_time_scope import PARAMETERS, RESULTS
    if not isinstance(abi, dict) or set(abi) != {'parameterTypes', 'returnParameter', 'returnType'}:
        raise ValueError('SYSTEM_OBSERVER_ABI_INVALID')
    types, index = abi['parameterTypes'], abi['returnParameter']
    if (not isinstance(types, list) or not 1 <= len(types) <= 4 or type(index) is not int
            or not 0 <= index < len(types) or types[index] != abi['returnType']
            or types[index] not in RESULTS or any(t not in PARAMETERS for t in types)):
        raise ValueError('SYSTEM_OBSERVER_ABI_INVALID')
    # Nothing from the input is interpolated as a C expression. Distinct nonzero
    # values detect wrong argument selection, including high-bit truncation.
    args = ['0' if t.endswith('*') else (hex(0x8123456789abcdef + i) + 'ULL'
            if t in RESULTS else str(i + 1)) for i, t in enumerate(types)]
    return 'if (' + symbol + '(' + ','.join(args) + ') != ' + args[index] + ') __builtin_trap();'


def scope(source, finding, clang):
    source=Path(source).resolve()
    if digest(source.read_bytes())!=finding.get('sourceDigest'):raise ValueError('SYSTEM_SCOPE_SOURCE_CHANGED')
    command=[str(clang),'--target=riscv64','-march=rv64i','-mabi=lp64','-Xclang','-ast-dump=json','-fsyntax-only',str(source)]
    result=subprocess.run(command,capture_output=True,text=True,timeout=120,check=False)
    if result.returncode:raise ValueError('SYSTEM_SCOPE_AST_FAILED:'+result.stderr[-1000:])
    root=json.loads(result.stdout);functions=[]
    for node in root.get('inner',[]):
        if node.get('kind')=='FileScopeAsmDecl':raise ValueError('SYSTEM_SCOPE_FILE_ASM_UNSUPPORTED')
        body=[n for n in node.get('inner',[]) if n.get('kind')=='CompoundStmt']
        if node.get('kind')=='FunctionDecl' and body:
            functions.append((node,body[0]))
        if node.get('kind')=='VarDecl' and not node.get('loc',{}).get('includedFrom'):
            raise ValueError('SYSTEM_SCOPE_GLOBAL_OBJECT_UNSUPPORTED')
    fragment=finding['fragment'];name=fragment.get('enclosingFunction')
    if any(child.get('kind') in {'ConstructorAttr','DestructorAttr'}
           for fn,_ in functions for child in fn.get('inner',[])):
        raise ValueError('SYSTEM_SCOPE_STARTUP_EFFECT_CLOSURE_REQUIRED')
    selected=[pair for pair in functions if pair[0].get('name')==name]
    if len(selected)!=1:
        raise ValueError('SYSTEM_SCOPE_FUNCTION_UNSUPPORTED')
    # Selection is not call permission: the chosen entry still has to be a
    # sole SYSTEM asm. Do not discard any finding or construction dependency.
    function,body=selected[0]
    ast, abi = _entry(root, function, body, 'SYSTEM_SCOPE_ENTRY_UNSUPPORTED')
    if (ast.get('kind') != 'GCCAsmStmt'
            or fragment.get('inputs') or fragment.get('outputs') or fragment.get('gotoLabels')
            or not fragment.get('isVolatile') or sorted(fragment.get('clobbers',[]))!=['memory']):
        raise ValueError('SYSTEM_SCOPE_VOID_SINGLE_VOLATILE_MEMORY_ASM_REQUIRED')
    begin=ast['range']['begin'].get('offset');end=ast['range']['end'].get('offset')
    if (begin!=fragment.get('astBeginOffset',begin) or end!=fragment.get('astEndOffset',end)):
        # Clang producer versions can disagree on end-token ownership. Binding
        # by the already replayed compiler candidate still requires exact begin.
        if begin!=fragment.get('astBeginOffset'):raise ValueError('SYSTEM_SCOPE_ASM_RANGE_MISMATCH')
    def stable(node):
        if isinstance(node,dict):return {k:stable(v) for k,v in node.items() if k not in {'id','previousDecl','parentDeclContextId','typeAliasDeclId'}}
        if isinstance(node,list):return [stable(v) for v in node]
        return node
    value={'schemaVersion':'riscv2x86.controlled-system-scope.v1','sourceDigest':finding['sourceDigest'],
        'fragmentId':fragment.get('id') or fragment.get('fragmentId'),'functionSymbol':name,
        'functionIdentity':fragment['compilerFragmentAuthority']['functionIdentity'],
        'astIdentity':semantic_identity(stable(function)),'astCompilerDigest':digest(Path(clang).read_bytes()),
        'asmBegin':begin,'asmEnd':end}
    if abi is not None:
        value.update(schemaVersion='riscv2x86.controlled-system-scope.v2', observerABI=abi)
    value['scopeIdentity']=semantic_identity(value)
    return value


def target_scope(target, symbol, callable_identifier, clang, implementation, observer_abi=None):
    """Reject target-only branches/objects outside the approved single call."""
    command=[str(clang),'--target=x86_64-linux-gnu','-I',str(implementation),
        '-include',str(Path(implementation)/'controlled_system.h'),'-Xclang','-ast-dump=json',
        '-fsyntax-only',str(Path(target).resolve())]
    result=subprocess.run(command,capture_output=True,text=True,timeout=120,check=False)
    if result.returncode:raise ValueError('SYSTEM_TARGET_SCOPE_AST_FAILED:'+result.stderr[-1000:])
    root=json.loads(result.stdout);functions=[]
    for node in root.get('inner',[]):
        if node.get('kind')=='FileScopeAsmDecl':raise ValueError('SYSTEM_TARGET_SCOPE_FILE_ASM_UNSUPPORTED')
        body=[n for n in node.get('inner',[]) if n.get('kind')=='CompoundStmt']
        if node.get('kind')=='FunctionDecl' and body:functions.append((node,body[0]))
        if node.get('kind')=='VarDecl' and not node.get('loc',{}).get('includedFrom'):
            raise ValueError('SYSTEM_TARGET_SCOPE_GLOBAL_OBJECT_UNSUPPORTED')
    if any(child.get('kind') in {'ConstructorAttr','DestructorAttr'}
           for fn,_ in functions for child in fn.get('inner',[])):
        raise ValueError('SYSTEM_TARGET_SCOPE_STARTUP_EFFECT_CLOSURE_REQUIRED')
    selected=[pair for pair in functions if pair[0].get('name')==symbol]
    if len(selected)!=1:
        raise ValueError('SYSTEM_TARGET_SCOPE_FUNCTION_UNSUPPORTED')
    function,body=selected[0]
    call, abi = _entry(root, function, body, 'SYSTEM_TARGET_SCOPE_SINGLE_CALL_REQUIRED')
    if abi != observer_abi:
        raise ValueError('SYSTEM_TARGET_SCOPE_ABI_MISMATCH')
    if call.get('kind') != 'CallExpr' or len(call.get('inner', [])) != 1:
        raise ValueError('SYSTEM_TARGET_SCOPE_SINGLE_CALL_REQUIRED')
    callee = call['inner'][0]
    if callee.get('kind')=='ImplicitCastExpr' and len(callee.get('inner',[]))==1:callee=callee['inner'][0]
    if (callee.get('kind')!='DeclRefExpr' or callee.get('referencedDecl',{}).get('kind')!='FunctionDecl'
            or callee['referencedDecl'].get('name')!=callable_identifier):
        raise ValueError('SYSTEM_TARGET_SCOPE_CALLEE_MISMATCH')
