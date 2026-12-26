"""Logical coordinates for replayed, compiler-bound static regions.

No execution receipt, address-space alias guarantee or physical access claim.
The caller replays the approved replacement and GNU contract first.
"""
import re
from .compiler_expression import validate_expression
from .compiler_operand_type import compiler_operand_type_from_dict
from .l3_trace_support import identity


def require(value, reason):
    if not value:
        raise ValueError('L3_REGION_' + reason)


def unparen(node):
    while node['kind'] == 'ParenExpr':
        node, = node['children']
    return node


def array_slot(expr, declaration, typ):
    sub = unparen(expr)
    require(sub['kind'] == 'ArraySubscriptExpr' and sub['valueCategory'] == 'lvalue',
            'ARRAY_LVALUE_REQUIRED')
    decay, index = map(unparen, sub['children'])
    require(decay['kind'] == 'ImplicitCastExpr' and decay['operation'] == 'ArrayToPointerDecay'
            and index['kind'] == 'IntegerLiteral' and index['literalValue'].isdigit(),
            'FIXED_SUBSCRIPT_REQUIRED')
    base = unparen(decay['children'][0])
    require(base['kind'] == 'DeclRefExpr' and base['valueCategory'] == 'lvalue'
            and base['declarationIdentity'] == declaration['id'], 'ARRAY_DECLARATION_MISMATCH')
    # The declaration retains typedef spelling. Element width comes from the
    # Clang API for this exact joined expression, never from a typedef name.
    def extent(text):
        match = re.fullmatch(r'([^\[\]*]+?)\s*\[([1-9][0-9]*)\]', text.strip())
        require(match and not re.search(r'\b(?:volatile|_Atomic)\b', match[1]), 'ARRAY_LAYOUT_REQUIRED')
        return int(match[2])
    count = extent(declaration['canonicalType'])
    require(count == extent(base['canonicalType']) and typ.is_integer and not typ.is_pointer
            and typ.side_effect_free and not typ.qualifiers and typ.width_bits in (8, 16, 32, 64)
            and ' '.join(sub['canonicalType'].split()) == typ.canonical_type,
            'ARRAY_ELEMENT_TYPE_MISMATCH')
    i = int(index['literalValue'])
    size = typ.width_bits // 8
    require(0 <= i < count and count * size < 1 << 63, 'ARRAY_BOUNDS')
    return count * size, i * size, size


def array_projection(fragment, fn, contract, kind):
    authority = fragment['compilerFragmentAuthority']
    evaluation = authority['candidate']['expressionEvaluation']
    rows = [x for x in evaluation['bindings'] if x['role'] == 'memory_lvalue']
    require(len(rows) == 1 and kind in ('memory_load','memory_store'), 'SINGLE_MEMORY_REQUIRED')
    row, = rows
    i = row['operandIndex']
    require(type(i) is int and i >= 0, "OPERAND_INDEX")
    joined = evaluation['expressionJoin']['operands'][i]
    require(all(joined[k] == row[k] for k in ("operandIndex", "role", "access", "sourceConstraint",
                                                "compilerTypeIdentity")), "EXPRESSION_JOIN_MISMATCH")
    expr = joined['expression']
    validate_expression(expr, source_digest=authority['sourceDigest'],
                        function_identity=authority['functionIdentity'])
    typ = compiler_operand_type_from_dict(joined['compilerType'])
    write = kind == 'memory_store'
    access = 'output' if write else 'input'
    require(row['access'] == access and row['sourceConstraint'] == ('=m' if write else 'm')
            and row['expressionIdentity'] == expr['expressionIdentity'] == joined['expressionIdentity']
            and row['compilerTypeIdentity'] == typ.type_identity
            and row['addressNode']['expressionIdentity'] == row['expressionIdentity']
            and (not write or typ.modifiable_lvalue), 'LVALUE_MISMATCH')
    targets = [x for x in contract['target'] if 'memory' in x['classes']]
    require(len(targets) == 1 and targets[0]['classes'] == ['memory']
            and targets[0]['index'] == i and targets[0]['access'] == access
            and targets[0]['width'] == typ.width_bits, 'TARGET_MEMORY_MISMATCH')
    sub = unparen(expr)
    require(sub['kind'] == 'ArraySubscriptExpr', 'ARRAY_LVALUE_REQUIRED')
    decay = unparen(sub['children'][0])
    require(decay['kind'] == 'ImplicitCastExpr' and decay['operation'] == 'ArrayToPointerDecay',
            'ARRAY_BASE_REQUIRED')
    decl = unparen(decay['children'][0])['declarationIdentity']
    boundary = fn['l2OperandBoundary']
    require(decl in boundary['declarations'] and decl not in boundary['parameterDeclarationIds'],
            'LOCAL_DECLARATION_REQUIRED')
    size, offset, width = array_slot(expr, dict(boundary['declarations'][decl], id=decl), typ)
    return dict(domain='declared-array', objectIdentity=decl, objectBytes=size,
                expressionIdentity=expr['expressionIdentity'],
                accesses=[dict(kind='store' if write else 'load', offset=offset,
                               widthBytes=width, operand=i)])


def frame_projection(contract, profile, proof):
    from .l2_private_frame import _slot
    size, alignment, store, load = _slot(contract['privateFrame'])
    m = profile.memory_shape
    require(profile.pattern_kind.value == 'composite' and m.reads and m.writes and not m.atomic
            and profile.internal_state_shape.escape_complete
            and len(proof.relations) == len(proof.source_effects) == len(proof.target_effects) == 1
            and proof.source_effects[0].effect_kind == proof.target_effects[0].effect_kind == 'WriteMemory'
            and proof.source_effects[0].logical_subject
            and proof.source_effects[0].logical_subject == proof.target_effects[0].logical_subject
            and {'kind','memory_coordinates','memory_order','subject','value'}.issubset(
                proof.relations[0].preserved_properties), 'FRAME_SCOPE_MISMATCH')
    # The second access is justified by privateFrame and renderer replay,
    # never inferred from the single outer WriteMemory summary.
    return dict(domain='private-frame', objectIdentity=identity(contract['privateFrame']),
                objectBytes=size, alignment=alignment,
                accesses=[dict(kind=x['kind'], offset=x['offset'], widthBytes=x['width']//8,
                               operand=x['operand']) for x in (store,load)])


def validate_projection(p):
    """Structural audit only. Consumption also requires compiler/proof replay."""
    require(isinstance(p,dict) and p.get('domain') in ('declared-array','private-frame'),
            'PROJECTION_INVALID')
    frame = p['domain'] == 'private-frame'
    extra = 'alignment' if frame else 'expressionIdentity'
    require(set(p) == {'domain','objectIdentity','objectBytes','accesses',extra}
            and re.fullmatch('sha256:[0-9a-f]{64}',str(p['objectIdentity']))
            and type(p['objectBytes']) is int and 0 < p['objectBytes'] < 1 << 63,
            'OBJECT_INVALID')
    if frame:
        a = p['alignment']
        require(type(a) is int and a>0 and not a & (a-1) and p['objectBytes']%16==0
                and p['objectBytes']<=2048, 'FRAME_LAYOUT')
    else:
        require(re.fullmatch('sha256:[0-9a-f]{64}',str(p[extra])), 'EXPRESSION_INVALID')
    events = p['accesses']
    require(isinstance(events,list) and len(events)==(2 if frame else 1), 'EVENT_COUNT')
    for e in events:
        require(isinstance(e,dict) and set(e)=={'kind','offset','widthBytes','operand'}
                and e['kind'] in ('load','store') and type(e['operand']) is int and e['operand']>=0
                and type(e['offset']) is int and type(e['widthBytes']) is int
                and e['widthBytes'] in (1,2,4,8) and e['offset']%e['widthBytes']==0
                and p['objectBytes']%e['widthBytes']==0
                and 0<=e['offset']<=p['objectBytes']-e['widthBytes'], 'EVENT_BOUNDS')
    if frame:
        x,y=events
        require((x['kind'],y['kind'])==('store','load') and x['widthBytes'] in (4,8)
                and x['operand']!=y['operand'] and x['offset']==y['offset']
                and x['widthBytes']==y['widthBytes'], 'FRAME_SEQUENCE')
