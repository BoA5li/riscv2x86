"""Compiler-bound conversion of existing finite API domains to L1 entries.

No new inputs, assumptions or translation path are generated. Each theorem is
restricted to one already validated case and all valid physical placements.
"""
from . import native_api_contract as api
from . import native_captured_deployment as d


def derive(reference, project_identity, selections):
    from .native_original_api import REQUEST
    d.verify_snapshot(reference)
    request = d.read(reference['path'])
    api.fields(request, ('schemaVersion','projectEvaluationIdentity','functionBindingIdentity',
                         'domain','assumptionSources'), 'L1_API_REQUEST')
    if request['schemaVersion'] != REQUEST or request['projectEvaluationIdentity'] != project_identity:
        raise ValueError('L1_API_ENTRY_PROJECT_MISMATCH')
    selected = selections.get(request['functionBindingIdentity'])
    if selected is None: raise ValueError('L1_API_ENTRY_FUNCTION_MISMATCH')
    domain = request['domain']
    if domain.get('schemaVersion') == api.SCHEMA_V2 and domain.get('sourceDigest') != selected['sourceDigest']:
        raise ValueError('L1_API_ENTRY_SOURCE_MISMATCH')
    if not isinstance(request['assumptionSources'],list) or not request['assumptionSources']:
        raise ValueError('L1_API_ENTRY_ASSUMPTION_SOURCES_REQUIRED')
    d.verify_snapshots(request['assumptionSources'])
    cases = api.validate(domain, selected['interface'])
    result = []
    for case in cases:
        bindings = []; predicates = []
        for i,(arg,typ) in enumerate(zip(case['arguments'],selected['interface']['parameters'])):
            if typ['kind'] == 'integer':
                predicates.append({'eq':[{'argument':i},{'constant':arg['integer']}]})
            else:
                bindings.append({'parameterIndex':i,'objectId':arg['object'],
                    'offsetBytes':arg['offsetElements']*(typ['bits']//8)})
        # The original harness allocates mutable arrays. A const parameter
        # is only a qualified view; it does not make its backing object read-only.
        objects = []
        for name,row in case['objects'].items():
            width = row['type']['bits']//8
            raw = b''.join((n % (1 << row['type']['bits'])).to_bytes(width,'little') for n in row['values'])
            objects.append({'objectId':name,'bytes':len(raw),'alignment':row['alignment'],
                'writable':True,'initialized':True,'observable':True,'initialBytes':list(raw)})
        entry={'schemaVersion':'riscv2x86.l1-object-entry-contract.v2',
               'objects':objects,'bindings':bindings,'preconditions':predicates}
        if 'regions' in case:
            entry['schemaVersion']='riscv2x86.l1-object-entry-contract.v3'
            for row in objects:del row['observable']
            entry['regions']=[{'objectId':r['object'],
                'offsetBytes':r['start']*(case['objects'][r['object']]['type']['bits']//8),
                'bytes':r['length']*(case['objects'][r['object']]['type']['bits']//8),'mode':r['mode']}
                for r in case['regions']]
        result.append(entry)
    d.verify_snapshot(reference); d.verify_snapshots(request['assumptionSources'])
    return request['functionBindingIdentity'], result
