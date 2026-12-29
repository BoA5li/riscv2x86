"""Finite return/export observations only. Never supply a trace object address."""
import re
from .l3_trace_support import identity, require_json_match
from .lrsc_semantics import stored_result
from .l3_atomic_semantics import result


def bind(fn, atom, widths, key, sidecar, obligations, returned):
    r = fn['compilerLocalRmwScope']
    sig = fn['compilerMemoryCallSignature']
    boundary = fn['l2OperandBoundary']
    if (r.get('schemaVersion') != 'riscv2x86.local-rmw-scope.v1'
            or r['scopeIdentity'] != identity({k:v for k,v in r.items() if k != 'scopeIdentity'})
            or sig['factsIdentity'] != identity({k:v for k,v in sig.items() if k != 'factsIdentity'})
            or r['signature'] != sig['factsIdentity'] or sig['targetABI'] != 'linux-lp64'
            or any(x['sourceDigest'] != fn['sourceDigest'] or x['functionIdentity'] != fn['functionId']
                   for x in (r, sig)) or not re.fullmatch(r'[A-Za-z_]\w*',fn['name'],re.ASCII)):
        raise ValueError('LOCAL_RMW_SCOPE_MISMATCH')
    order = [r[k+'Parameter'] for k in ('initial','value','export')]
    if any(type(i) is not int for i in order) or sorted(order) != [0,1,2]:
        raise ValueError('LOCAL_RMW_ARGUMENT_ROLES')
    from .compiler_memory_signature import type_fact
    ids = boundary['parameterDeclarationIds']
    if len(ids) != 3 or not all(ids) or len(set(ids)) != 3:
        raise ValueError('LOCAL_RMW_PARAMETERS')
    expected = [dict(type_fact('unsigned long *' if i==order[2] else 'unsigned long'),
                     declarationIdentity=d) for i,d in enumerate(ids)]
    require_json_match(sig['parameters'],expected,'LOCAL_RMW_PARAMETER_TYPES')
    require_json_match(sig['result'],type_fact('unsigned long'),'LOCAL_RMW_RETURN_TYPE')
    require_json_match([r['asmBegin'],r['asmEnd'],r['objectWidth'],r['addressOperand'],
                        r['valueOperand'],r['oldOperand']],
                       [key['beginOffset'],key['endOffset'],atom['width_bits'],atom['address_operand_index'],
                        atom['value_operand_index'],atom['result_operand_index']], 'LOCAL_RMW_OPERAND_BINDING')
    slots = boundary['asmOperandDeclarationIds']
    bits = r['objectWidth']
    obj = r['objectDeclaration']
    ops = {o.operand_index:o for o in sidecar.operands}
    if (bits not in (32,64) or widths['inputCarrierWidth'] != 64 or widths['resultCarrierWidth'] != 64
            or widths['resultExtension'] != ('sign_extend' if bits==32 else 'identity')
            or atom['result_semantics'] != 'old_value' or returned not in (None,'old')
            or obj in ids or slots[r['addressOperand']] != obj
            or atom['memory_object_identity'] != 'declared-local:'+obj
            or sidecar.memory_objects[0].size_bytes != bits//8
            or slots[r['valueOperand']] != ids[order[1]]
            or ops[r['valueOperand']].parameter_index != order[1]
            or slots[r['oldOperand']] != boundary['returnDeclarationId']
            or ops[r['oldOperand']].declaration_id != boundary['returnDeclarationId']):
        raise ValueError('LOCAL_RMW_OBSERVATION_DOMAIN')
    body = dict(schemaVersion='riscv2x86.local-rmw-functional-probe.v1',name=fn['name'],
                roles=order,scope=r,operation=atom,widthRoles=widths,obligations=obligations,
                authorityIdentity=sidecar.authority_identity,claimsL3=False)
    return dict(body,probeIdentity=identity(body))


def vectors(probe):
    from .l3_atomic_spec import samples
    # Vary upper initial bits independently to exercise the C conversion too.
    plan = samples(dict(operation=dict(width_bits=64),widthRoles=probe['widthRoles']))
    return [(int(x['old'],16),int(x['input'],16)) for x in plan['inputs']]


def expected(probe, initial, value):
    atom = probe['operation']
    bits = atom['width_bits']
    mask = (1<<bits)-1
    old = initial & mask
    returned = old | (((1<<64)-1)^mask) if old & (1<<(bits-1)) else old
    op = atom['rmw_operation']
    from .atomic_extrema import EXTREMA_RELATIONS
    after = (result if op=='exchange' or op in EXTREMA_RELATIONS else stored_result)(op,old,value,bits)
    return returned,after


def harness(probe):
    name = probe['name']
    types = ['unsigned long']*3
    args = ['']*3
    initial,value,export = probe['roles']
    types[export] += ' *'
    args[initial],args[value],args[export] = 'v[i][0]','v[i][1]','&cell[1]'
    rows = ','.join('{%dUL,%dUL}' % pair for pair in vectors(probe))
    return f"""#include <stdio.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
extern unsigned long {name}({','.join(types)});
int main(void){{
    const unsigned long v[][2]={{{rows}}};
    for(unsigned i=0;i<sizeof(v)/sizeof(v[0]);++i){{
        unsigned long cell[3]={{17,0,31}};
        for(unsigned j=0;j<2;++j){{
            cell[1]=j?~0UL:0;
            unsigned long out={name}({','.join(args)});
            if(cell[0]!=17 || cell[2]!=31)return 3;
            printf("%u %u %016lx %016lx\\n",i,j,out,cell[1]);
        }}
    }}
}}
"""


def audit(probe, stdout):
    lines = stdout.splitlines()
    expected_lines = ['%d %d %016x %016x' % (i,j,*expected(probe,a,b))
                      for i,(a,b) in enumerate(vectors(probe)) for j in range(2)]
    if lines != expected_lines:
        raise ValueError('LOCAL_RMW_OUTCOME_MISMATCH')
    return len(lines)
