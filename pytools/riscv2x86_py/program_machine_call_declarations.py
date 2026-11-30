"""Original compiler declaration observations, not dynamic callee contracts.

Only declaration IDs from direct CallExpr callee subtrees are joined. A matching
linker spelling at a machine target is an observation, not call-site attribution
or evidence that an interposable implementation honors the declaration.
"""
from .compiler_native_instance_binding import _nodes

NORETURN_ATTRIBUTES = {'NoReturnAttr', 'C11NoReturnAttr', 'CXX11NoReturnAttr'}


def observations(ast, owner_path, project_identity):
    nodes = _nodes(ast)
    declarations = {node['id']: (node, path) for node, path, _ in nodes
                    if node.get('kind') == 'FunctionDecl' and isinstance(node.get('id'), str)}
    result = []
    for call, path, owner in nodes:
        if call.get('kind') != 'CallExpr' or owner != list(owner_path) or not call.get('inner'):
            continue
        refs = [node['referencedDecl']['id'] for node, _, _ in _nodes(call['inner'][0])
                if node.get('kind') == 'DeclRefExpr'
                and isinstance(node.get('referencedDecl'), dict)
                and node['referencedDecl'].get('kind') == 'FunctionDecl'
                and isinstance(node['referencedDecl'].get('id'), str)]
        if len(refs) != 1 or refs[0] not in declarations:
            continue
        declaration, decl_path = declarations[refs[0]]
        symbol = declaration.get('mangledName')
        if not isinstance(symbol, str) or not symbol:
            continue
        attrs = sorted({child.get('kind') for child in declaration.get('inner', [])
                        if child.get('kind') in NORETURN_ATTRIBUTES})
        result.append({'compilerDeclarationIdentity': refs[0], 'declarationAstPath': decl_path,
                       'callAstPath': path, 'compilerLinkerName': symbol,
                       'observedNoReturnAttributes': attrs,
                       'compilerDeclarationNoReturnObserved': bool(attrs),
                       'projectEvaluationIdentity': project_identity,
                       'machineCallsiteAttributionVerified': False,
                       'runtimeNoReturnVerified': False,
                       'scope': 'compiler-direct-call-declaration-not-runtime-callee-behavior'})
    return result


def attach(facts, declarations):
    facts['compilerCallDeclarations'] = declarations
    for target in facts['externalTransferIdentities']:
        symbol = target.get('symbol', {}).get('name')
        symbols = {s['name'] for s in target.get('symbols', [])}
        if symbol is not None:
            symbols.add(symbol)
        target['compilerDeclarationObservations'] = [row for row in declarations
                                                   if row['compilerLinkerName'] in symbols]
    return facts
