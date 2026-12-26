"""Bounded register-scalar data-access absence, with actual entry/exit capture."""
from .l3_property_obligations import analyze


def scalar_spec(finding, *, joint_versioned=False):
    obligations=analyze(finding); a=finding['approvalArtifact']
    from .l2_authority import l2_authority_sidecar_from_dict
    sidecar=l2_authority_sidecar_from_dict(a['l2AuthoritySidecar'])
    raw=finding['l2SemanticProfile']; mem=raw['memoryShape']; state=raw['internalStateShape']
    from .versioned_program_contract import load as versioned_boundary
    versioned = versioned_boundary(finding) if joint_versioned else None
    if (raw['patternKind'] not in ({'scalar','composite'} if versioned is not None else {'scalar'}) or mem['reads'] or mem['writes'] or mem['atomic']
            or (versioned is None and (state['hasMultipleOperations'] or state['hasInternalValues']))
            or obligations['requiredProperties']!=[{'propertyId':'memory.fragment-access','dimension':'access_pattern','unit':'fragment'}]
            or sidecar.memory_objects or sidecar.runtime_contracts or sidecar.ignored_state
            or sidecar.control_flow or sidecar.ordering
            or any(x.effect_kind!='ScalarResult' or not x.complete for x in sidecar.source_effects)
            or not sidecar.source_effects
            or any(x.relation_kind!='exact' or not x.complete for x in sidecar.approved_effect_relations)):
        raise ValueError('L3_SCALAR_STRAIGHT_LINE_REGISTER_DOMAIN_REQUIRED')
    return {'fragmentId':obligations['fragmentId'],'programId':obligations['programId'],
        'objectId':'','sourceEffectId':'','offset':0,'width':0,'size':0,'alignment':0,
        'access':'none','observationUnit':'compiler-asm-region','authorityIdentity':sidecar.authority_identity}


def trace_spec(finding):
    # Dispatch on typed source shape, never mnemonic or filename.
    if (finding.get('l2SemanticProfile') or {}).get('patternKind')=='scalar':
        return scalar_spec(finding)
    from .l3_memory_intent import memory_spec
    return memory_spec(finding)


def scalar_harness(scope, samples):
    if 'callSignature' in scope:
        return vector_harness(scope, samples)
    return r'''#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
extern %s %s(%s);
int main(int argc,char **argv){
 if(argc!=2 || strlen(argv[1])!=64) return 2;
 for(unsigned sample=0;sample<%d;++sample){
  uint64_t input=UINT64_C(0x1020304050607080)+sample;
  uint64_t value=(uint64_t)%s((%s)input);
  printf("{\"token\":\"%%s\",\"sample\":%%u,\"input\":\"%%016" PRIx64 "\",\"value\":\"%%016" PRIx64 "\"}\n",argv[1],sample,input,value);
 }
 return 0;
}
''' % (scope['returnType'],scope['name'],scope['parameterType'],samples,scope['name'],scope['parameterType'])


def parse_samples(stdout,token,samples,signature=None):
    import json,re
    if signature is not None:
        from .l3_scalar_call import sample_plan
        plan=sample_plan(signature,samples); rows=[]
        for line in stdout.splitlines():
            row=json.loads(line)
            if (not isinstance(row,dict) or set(row)!={'schemaVersion','token','sample','inputs','value','planIdentity'}
                    or row['schemaVersion']!='riscv2x86.l3-scalar-sample.v2'
                    or row['token']!=token or type(row['sample']) is not int or row['sample']!=len(rows)
                    or len(rows)>=samples or row['inputs']!=plan['inputs'][len(rows)]
                    or row['planIdentity']!=plan['planIdentity']
                    or not isinstance(row['value'],str) or re.fullmatch('[0-9a-f]{16}',row['value']) is None):
                raise ValueError('L3_SCALAR_RUNTIME_SAMPLE_INVALID')
            rows.append(row)
        if len(rows)!=samples:raise ValueError('L3_SCALAR_RUNTIME_SAMPLES_MISSING')
        return rows
    rows=[]
    for line in stdout.splitlines():
        row=json.loads(line)
        if (not isinstance(row,dict) or set(row)!={'token','sample','input','value'}
                or row['token']!=token or type(row['sample']) is not int or row['sample']!=len(rows)
                or any(not isinstance(row[k],str) or re.fullmatch('[0-9a-f]{16}',row[k]) is None for k in ('input','value'))
                or int(row['input'],16)!=0x1020304050607080+len(rows)):
            raise ValueError('L3_SCALAR_RUNTIME_SAMPLE_INVALID')
        rows.append(row)
    if len(rows)!=samples:raise ValueError('L3_SCALAR_RUNTIME_SAMPLES_MISSING')
    return rows


def vector_harness(scope, samples, *, plan=None):
    from .l3_scalar_call import sample_plan
    import re
    if not isinstance(scope['name'],str) or re.fullmatch('[A-Za-z_][A-Za-z0-9_]*',scope['name']) is None:
        raise ValueError('L3_SCALAR_CALL_NAME_INVALID')
    signature=scope['callSignature']
    if plan is None:plan=sample_plan(signature,samples)
    else:
        from .l3_control_binding import validate as validate_signature
        from .l3_trace_support import identity
        validate_signature(signature)
        if (plan.get('signatureIdentity')!=signature['signatureIdentity'] or type(samples) is not int
                or not 1<=samples<=32 or len(plan.get('inputs',[]))!=samples
                or plan.get('planIdentity')!=identity({k:v for k,v in plan.items() if k!='planIdentity'})
                or any(not isinstance(row,list) or len(row)!=len(signature['parameters'])
                       or any(not isinstance(x,str) or re.fullmatch('[0-9a-f]{16}',x) is None for x in row) for row in plan['inputs'])):
            raise ValueError('L3_CONTROL_HARNESS_PLAN_INVALID')
    types=[p['cType'] for p in signature['parameters']]
    data=',\n'.join('{'+','.join('UINT64_C(0x'+x+')' for x in row)+'}' for row in plan['inputs'])
    arguments=[]
    for i,p in enumerate(signature['parameters']):
        if i in signature.get('inertPointers',[]):
            arguments.append('&('+p['pointee']['cType']+'){0}')
            continue
        x=f'inputs[sample][{i}]'
        # Every conversion to int64_t is in range; subtraction remains in range.
        arguments.append(f'({x} <= INT64_MAX ? (int64_t){x} : -INT64_C(1)-(int64_t)(UINT64_MAX-{x}))'
                         if p['signed'] else x)
    inputs_format=','.join('\\"%016" PRIx64 "\\"' for _ in types)
    inputs_args=','.join(f'inputs[sample][{i}]' for i in range(len(types)))
    return '''#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
extern %s %s(%s);
int main(int argc,char **argv){
 if(argc!=2 || strlen(argv[1])!=64) return 2;
 const uint64_t inputs[%d][%d]={%s};
 for(unsigned sample=0;sample<%d;++sample){
  uint64_t value=(uint64_t)%s(%s);
  printf("{\\"schemaVersion\\":\\"riscv2x86.l3-scalar-sample.v2\\",\\"token\\":\\"%%s\\",\\"sample\\":%%u,\\"inputs\\":[%s],\\"value\\":\\"%%016" PRIx64 "\\",\\"planIdentity\\":\\"%s\\"}\\n",argv[1],sample,%s,value);
 }
 return 0;
}
''' % (signature['result']['cType'],scope['name'],','.join(types),samples,len(types),data,samples,
       scope['name'],','.join(arguments),inputs_format,plan['planIdentity'],inputs_args)
