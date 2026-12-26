"""Measure projected event order/width and relative addresses without inventing an object base."""
from .l3_region_projection import validate_projection, require


def check_events(projection, observation, region, count, bases=None):
    validate_projection(projection)
    expected=projection['accesses']
    paths=observation['paths']
    memory=observation['memory']
    require(count>0 and len(paths)==count and len(memory)==len(expected)*count,'SAMPLE_COUNT')
    if bases is not None:
        require(len(bases)==count,'BASE_COUNT')
    for i,path in enumerate(paths):
        require(path['pcs'] and path['pcs'][0]==region['start'] and
                path['exit']==region['end'] and all(region['start']<=pc<region['end'] for pc in path['pcs'])
                and path['pcs']==sorted(set(path['pcs'])),'PC_PATH')
        first=memory[i*len(expected)]['address']
        previous=-1
        for j,access in enumerate(expected):
            event=memory[i*len(expected)+j]
            address=event['address']
            require(event['sample']==i and event['pc'] in path['pcs'] and event['pc']>previous
                    and event['size']==access['widthBytes'] and 0<address<=2**64-event['size']
                    and event['access']=={'load':'read','store':'write'}[access['kind']]
                    and address-first==access['offset']-expected[0]['offset'],'EVENT_MISMATCH')
            previous=event['pc']
            if bases is not None:
                base=bases[i]
                require(type(base) is int and 0<base<=2**64-projection['objectBytes']
                        and base%projection.get('alignment',1)==0
                        and address==base+access['offset'],'BASE_MISMATCH')
    return dict(samples=count,events=len(memory),independentBaseCompared=bases is not None,
                claimsL3=False,objectIdentity=projection['objectIdentity'])
