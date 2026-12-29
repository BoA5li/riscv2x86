"""Closed, register-only compare/select loops for local AMO extrema."""
from .atomic_extrema import EXTREMA_RELATIONS
from .l3_atomic_retry import decode


def need(ok, code):
    if not ok:
        raise ValueError('L3_EXTREMA_' + code)


def instruction(op, width):
    return dict(operation=op, width=width, resultRegister=0,
                mechanism='x86-locked-cas-loop', ordering='ordinary-memory-full-order')


def calibration_bytes(case):
    # RDI points to data, ESI/RSI holds input. Force exactly one failed CAS
    # with accumulator zero when the fixture starts with seven.
    width = case['width']
    relation = EXTREMA_RELATIONS[case['operation']]
    rex = '48 ' if width == 64 else ''
    initial = bytes.fromhex('31 c0' if case['retry'] else rex+'8b 07')
    cc = {'signed_min':'4c','signed_max':'4f','unsigned_min':'42','unsigned_max':'47'}[relation]
    body = [bytes.fromhex(x) for x in (
        ('49' if width == 64 else '41')+' 89 c0', rex+'89 c2', rex+'39 c6',
        rex+'0f '+cc+' d6', 'f0 '+rex+'0f b1 17')]
    return [initial,*body,bytes([0x75, 254-sum(map(len,body))])]


def calibration_machine(code, base, case):
    parts = calibration_bytes(case)
    need(code == b''.join(parts), 'CALIBRATION_BYTES')
    start = base
    pcs = []
    for b in parts:
        pcs.append(base)
        base += len(b)
    return dict(instruction=instruction(case['operation'],case['width']),
                region=dict(start=start,end=base), retry=dict(prefixPCs=pcs[:1], loopPCs=pcs[1:],
                maximumAttempts=2, casPC=pcs[-2],
                initialMemory=[] if case['retry'] else [dict(pc=pcs[0])]))


def registers(raw, width, state, flags, relation):
    # Abstract values are input, current old, or their sign-bit-biased keys.
    # Only compare/select with a proven order may produce the desired value.
    rex = raw[0] if 64 <= raw[0] <= 79 else 0
    b = raw[bool(rex):]
    need((64 if rex & 8 else 32)==width and len(b)>=2, 'WIDTH')
    src = ((b[-1] >> 3)&7) + (8 if rex&4 else 0)
    dst = (b[-1]&7) + (8 if rex&1 else 0)
    if width==64 and 0xb8<=b[0]<=0xbf and b[1:]==(1<<63).to_bytes(8,'little'):
        dst = (b[0]&7)+(8 if rex&1 else 0)
        val = 'mask'
    elif width==32 and len(b)==6 and b[0]==0x8d and b[1]&0xc0==0x80 and b[1]&7!=4 and b[2:]==bytes.fromhex('00000080'):
        dst = ((b[1]>>3)&7)+(8 if rex&4 else 0)
        val = ('key',state.get((b[1]&7)+(8 if rex&1 else 0)))
    else:
        need(b[-1]>=192, 'REGISTER')
        if (len(b)==2 and b[0] in (0x8b,0x3b,0x33)) or (len(b)==3 and b[0]==15):
            src,dst = dst,src
        x,y = state.get(dst),state.get(src)
        if len(b)==2 and b[0] in (0x89,0x8b):
            val = y
        elif len(b)==2 and b[0] in (0x31,0x33):
            need('mask' in (x,y), 'MASK')
            val = ('key',y if x=='mask' else x)
            flags = None
        elif len(b)==2 and b[0] in (0x39,0x3b):
            return x,y
        elif len(b)==3 and b[0]==15 and flags:
            cc = b[1]
            need(cc in (66,67,70,71,76,77,78,79), 'CONDITION')
            signed = cc>=76
            left,right = flags
            biased = relation.startswith('signed') and not signed
            need(not signed or relation.startswith('signed'), 'SIGNEDNESS')
            if biased:
                need(all(isinstance(t,tuple) and t[0]=='key' for t in flags), 'BIAS')
                left,right = left[1],right[1]
            need({left,right}=={'input','old'} and {x,y}=={'input','old'}, 'COMPARE')
            smaller = left if cc in (66,70,76,78) else right
            need((y==smaller)==relation.endswith('_min'), 'SELECT')
            val = 'desired'
        else:
            raise ValueError('L3_EXTREMA_BODY')
    need(dst not in (0,4) and val is not None, 'CLOBBER')
    state[dst] = val
    return flags


def target(rows, probe):
    op = probe['operation']['rmw_operation']
    width = probe['operation']['width_bits']
    initial,value,export = [(7,6,2)[k] for k in probe['roles']]
    def read(i):
        decoded = decode(rows[i][1],rows[i][0])
        need(len(decoded)==1, 'BOUNDARY')
        return decoded[0]
    sites = [j for j,(_,b) in enumerate(rows) if b.startswith(b'\xf0')]
    need(len(sites)==1 and sites[0]+2<len(rows), 'CAS_COUNT')
    i, = sites
    c,br = read(i),read(i+1)
    need(c['op']=='cas' and c['locked'] and c['width']==width and c['address']['base']==4
         and br['op']=='branch' and not br['equal'], 'BACKEDGE')
    loop = [pc for pc,_ in rows].index(br['target'])
    need(2<=loop<i,'LOOP')
    address = c['address']
    def move(k, src, dst):
        try:
            r = read(k)
        except ValueError:
            return False
        return (r['op']=='move' and r['width']==width and r['source']==src
                and r['destination']==dst)
    starts = [k for k in range(max(0,loop-10),loop) if move(k,dict(register=initial),address)]
    need(len(starts)==1, 'INITIAL')
    start, = starts
    loads = [k for k in range(start+1,loop) if move(k,address,dict(register=0))]
    need(len(loads)==1, 'LOAD')
    state = {value:'input'}
    for k in range(start+1,loop):
        if k==loads[0]:
            state[0]='old'
        else:
            registers(rows[k][1],width,state,None,EXTREMA_RELATIONS[op])
    need(export not in state, 'EXPORT_CLOBBER')
    # Keep only loop invariants. A failed CMPXCHG supplies a new old value.
    writes = set()
    class Track(dict):
        def __setitem__(self,k,v):
            writes.add(k)
            super().__setitem__(k,v)
    for _ in range(2):
        env = Track(state)
        flags = None
        for _,b in rows[loop:i]:
            flags = registers(b,width,env,flags,EXTREMA_RELATIONS[op])
        need(env.get(c['desired'])=='desired' and export not in writes, 'DESIRED')
        for r in writes:
            state.pop(r,None)
    end = i+2
    if width==32 and [raw.hex() for _,raw in rows[end:end+2]]==['0500000080','480500000080']:
        end+=2
    elif width==32 and rows[end][1]==bytes.fromhex('4863c0'):
        end+=1
    need(end<len(rows),'EXIT')
    r=read(end)
    need(r['op']=='move' and r['source']==address and r['width']==width
         and r['destination'].get('register') not in (None,4,export),'RELOAD')
    return start,end,loop,i,instruction(op,width),{},0,rows[loads[0]][0]
