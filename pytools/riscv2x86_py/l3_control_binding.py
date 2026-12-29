"""Control-only compiler region facts. These never authorize memory observations."""
from .compiler_value_flow import identity
from .compiler_memory_signature import SCHEMA, type_fact
from .l3_trace_support import require_json_match

REGION='riscv2x86.compiler-control-region.v1'
CALL='riscv2x86.l3-inert-pointer-call.v1'


def region(node, fn, extent, operands, declaration, resolve):
    from .compiler_continuation_sites import _inert_prefix
    sig=fn.get('compilerMemoryCallSignature')
    if not sig or node.get('variadic') or node.get('storageClass')=='static':
        return None
    params=[x for x in node['inner'] if x.get('kind')=='ParmVarDecl']
    ids=[x.get('id') for x in params]
    if (not 1<=len(ids)<=4 or len(params)!=len(sig['parameters']) or not all(ids)
            or len(set(ids))!=len(ids) or any(p.get('inner') for p in params)):
        return None
    bodies=[x for x in node['inner'] if x.get('kind')=='CompoundStmt']
    if len(bodies)!=1:return None
    stmts=_inert_prefix(node,bodies[0].get('inner',[]),resolve)
    pointers=[i for i,t in enumerate(sig['parameters']) if t['kind']=='pointer']
    def uses_pointer(n):
        if n.get('kind')=='DeclRefExpr' and n.get('referencedDecl',{}).get('id') in {ids[i] for i in pointers}:
            return True
        return any(uses_pointer(c) for c in n.get('inner',[]))
    if any(uses_pointer(n) for n in stmts):return None
    sites=[x for x in stmts if x.get('kind')=='GCCAsmStmt']
    if len(sites)!=1 or not extent(sites[0]):return None
    asm=sites[0]
    start,end=extent(asm)
    body=dict(schemaVersion=REGION,sourceDigest=fn['sourceDigest'],functionIdentity=fn['functionId'],
              signature=sig['factsIdentity'],inertPointers=pointers,asmBegin=start,asmEnd=end)
    if [x.get('kind') for x in stmts]==['GCCAsmStmt','ReturnStmt','LabelStmt']:
        _,fall,label=stmts
        children=label.get('inner',[])
        if len(children)!=1 or children[0]['kind']!='ReturnStmt' or not label.get('name'):return None
        taken=children[0]
        for ret in (fall,taken):
            if not extent(ret) or len(ret.get('inner',[]))!=1:return None
            value=ret['inner'][0]
            while (value.get('kind')=='ParenExpr' or (value.get('kind')=='ImplicitCastExpr'
                   and value.get('castKind') in ('NoOp','IntegralCast'))) and len(value.get('inner',[]))==1:
                value=value['inner'][0]
            if value.get('kind')!='IntegerLiteral':return None
        refs=[declaration(x) for x in operands(asm) if x.get('kind')!='AddrLabelExpr']
        if not 1<=len(refs)<=2 or any(r not in ids for r in refs):return None
        if not start<end<=extent(fall)[0]<extent(taken)[0]:return None
        body.update(inputParameters=[ids.index(r) for r in refs],fallthroughBegin=extent(fall)[0],
                    labels=[dict(label=label['name'],statementBegin=extent(taken)[0])])
    elif not fn.get('compilerAtomicFunctionScope'):
        return None
    return dict(body,siteFactsIdentity=identity(body))


def checked(fn):
    r=fn.get('compilerControlRegion') or {}
    sig=fn.get('compilerMemoryCallSignature') or {}
    if (r.get('schemaVersion')!=REGION or r.get('functionIdentity')!=fn['functionId']
            or r.get('sourceDigest')!=fn['sourceDigest'] or r.get('signature')!=sig.get('factsIdentity')
            or r.get('siteFactsIdentity')!=identity({k:v for k,v in r.items() if k!='siteFactsIdentity'})):
        raise ValueError('L3_CONTROL_REGION_BINDING_REQUIRED')
    return r


def mixed(fn):
    raw=fn.get('compilerMemoryCallSignature') or {}
    if (raw.get('schemaVersion')!=SCHEMA or raw.get('targetABI')!='linux-lp64'
        or raw.get('sourceDigest')!=fn['sourceDigest'] or raw.get('functionIdentity')!=fn['functionId']
        or raw.get('factsIdentity')!=identity({k:v for k,v in raw.items() if k!='factsIdentity'})):
        raise ValueError('L3_CONTROL_COMPILER_CALL_SIGNATURE_REQUIRED')
    r=checked(fn)
    params=raw['parameters']
    ids=[p['declarationIdentity'] for p in params]
    if not (1<=len(ids)<=4 and len(ids)==fn['arity']==len(set(ids)) and all(ids)
            and ids==fn['l2OperandBoundary']['parameterDeclarationIds']):
        raise ValueError('L3_CONTROL_CALL_DECLARATIONS')
    body=dict(schemaVersion=CALL,parameters=params,result=raw['result'],region=r['siteFactsIdentity'],
              inertPointers=r['inertPointers'],functionIdentity=fn['functionId'],sourceDigest=fn['sourceDigest'])
    return validate(dict(body,signatureIdentity=identity(body)))


def validate(call):
    if call.get('schemaVersion')!=CALL:
        from .l3_scalar_call import validate_signature
        return validate_signature(call)
    if call['signatureIdentity']!=identity({k:v for k,v in call.items() if k!='signatureIdentity'}):
        raise ValueError('L3_CONTROL_CALL_CHANGED')
    ps=call['parameters']
    if (set(call)!={'schemaVersion','signatureIdentity','functionIdentity','sourceDigest',
                    'parameters','result','region','inertPointers'} or type(ps) is not list
            or not all(isinstance(p,dict) and isinstance(p.get('declarationIdentity'),str)
                       and p['declarationIdentity'] for p in ps)
            or len({p['declarationIdentity'] for p in ps})!=len(ps)):
        raise ValueError('L3_CONTROL_CALL_DECLARATIONS')
    pointers=[]
    for i,p in enumerate([*ps,call['result']]):
        t=type_fact(p['cType'])
        if not t or t.get('widthBits')!=64 or t.get('pointeeQualifiers'):
            raise ValueError('L3_CONTROL_TYPE_UNSUPPORTED')
        require_json_match(p,dict(t,declarationIdentity=p['declarationIdentity']) if i<len(ps) else t,
                           'L3_CONTROL_TYPE_MISMATCH')
        if t['kind']=='pointer':pointers.append(i)
    if not 1<=len(ps)<=4 or len(ps) in pointers or len(pointers)>=len(ps):
        raise ValueError('L3_CONTROL_CALL_DOMAIN')
    require_json_match(call['inertPointers'],pointers,'L3_CONTROL_POINTER_USAGE')
    return call


def predicate(facts, sites, fragment, fn):
    kinds={'eq':'equal','ne':'not_equal','zero':'equal','nonzero':'not_equal',
           'signed_lt':'signed_less','signed_le':'signed_less_equal',
           'unsigned_lt':'unsigned_less','unsigned_le':'unsigned_less_equal'}
    if facts.condition_kind not in kinds:raise ValueError('L3_CONTROL_GOTO_PREDICATE_UNSUPPORTED')
    bindings=[facts.lhs_binding]
    if facts.condition_kind not in ('zero','nonzero'):bindings.append(facts.rhs_binding)
    elif facts.rhs_binding is not None:raise ValueError('L3_CONTROL_GOTO_RHS')
    indexes=sites['inputParameters']
    key=fragment['compilerFragmentAuthority']['fragmentBindingKey']
    if (len(indexes)!=len(bindings) or set(bindings)!={f'operand:{i}' for i in range(len(indexes))}
        or len(fragment['inputs'])!=len(indexes) or len(sites['labels'])!=1
        or sites['labels'][0]['label']!=facts.taken_label_identity
        or (sites['asmBegin'],sites['asmEnd'])!=(key['beginOffset'],key['endOffset'])):
        raise ValueError('L3_CONTROL_GOTO_BINDING')
    params=fn['compilerMemoryCallSignature']['parameters']
    if any(type(i) is not int or not 0<=i<len(params) or params[i]['kind']!='integer'
           or params[i]['widthBits']!=64 for i in indexes):
        raise ValueError('L3_CONTROL_GOTO_TYPE')
    bindings_by_index=fragment['compilerFragmentAuthority']['candidate']['operandBindings']
    if len(bindings_by_index)!=len(indexes) or any(
        type(b['operandIndex']) is not int or b['operandIndex']!=i or b['access']!='input' or b['widthBits']!=64
        or b['declarationIdentity']!=params[indexes[i]]['declarationIdentity']
        for i,b in enumerate(bindings_by_index)):
        raise ValueError('L3_CONTROL_GOTO_DECLARATION')
    values=['parameter:'+str(indexes[int(b.split(':')[1])]) for b in bindings]
    return dict(kind=kinds[facts.condition_kind],left=values[0],right=values[1] if len(values)==2 else 0)
