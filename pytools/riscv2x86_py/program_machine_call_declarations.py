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
    """Bind observations by target value, never by incidental Python aliases.

    JSON round trips duplicate references. Reconstruct every representation of
    a catalogued target explicitly, including CFG call-site targetIdentity.
    Declarations remain observations, not callee-effect or runtime authority.
    """
    from .project_build_records import identity
    def key(value):
        return identity({k: v for k, v in value.items() if k != 'compilerDeclarationObservations'})
    targets = {}; seen = set()
    def collect(value):
        if id(value) in seen: return
        seen.add(id(value))
        if isinstance(value, dict):
            for target in value.get('externalTransferIdentities', []):
                targets[key(target)] = target
            for child in value.values(): collect(child)
        elif isinstance(value, list):
            for child in value: collect(child)
    collect(facts)
    annotated = {}; copies = {}
    def rebuild(value):
        if id(value) in copies: return copies[id(value)]
        if isinstance(value, dict):
            target_key = key(value) if 'entryAddress' in value and 'disposition' in value else None
            if target_key in targets:
                if target_key not in annotated:
                    result = {k: rebuild(v) for k, v in value.items() if k != 'compilerDeclarationObservations'}
                    symbol = result.get('symbol', {}).get('name')
                    symbols = {row['name'] for row in result.get('symbols', [])}
                    if symbol is not None: symbols.add(symbol)
                    result['compilerDeclarationObservations'] = [dict(row) for row in declarations
                        if row['compilerLinkerName'] in symbols]
                    annotated[target_key] = result
                return annotated[target_key]
            result = {}; copies[id(value)] = result
            result.update((k, rebuild(v)) for k, v in value.items())
            return result
        if isinstance(value, list):
            result = []; copies[id(value)] = result
            result.extend(rebuild(v) for v in value)
            return result
        return value
    result = rebuild(facts)
    result['compilerCallDeclarations'] = declarations
    facts.clear(); facts.update(result)
    return facts
