"""Bounded stack RMW windows. Decode bytes at disassembler boundaries, never mnemonic text."""
import re
from . import l3_atomic_retry as x
from .l3_atomic_machine import atomic_instruction, satisfies
from .lrsc_sequence import candidate
from .l3_trace_support import identity


def need(test, code):
    if not test:
        raise ValueError('LOCAL_TRACE_'+code)


def instructions(elf, name, listing):
    base = elf.symbol(name)[0]
    code = elf.code(name)
    rows = []
    for line in listing.splitlines():
        m = re.match(r'^\s*([0-9a-f]+):\s*([0-9a-f]+(?: [0-9a-f]{2})*)\s',line)
        if not m: continue
        pc = int(m[1],16)
        if not base <= pc < base+len(code): continue
        raw = bytes.fromhex(m[2])
        if elf.machine==243: raw=raw[::-1]
        rows.append((pc,raw))
    need(b''.join(b for _,b in rows)==code and rows[0][0]==base and
         all(p+len(b)==q for (p,b),(q,_) in zip(rows,rows[1:])), 'ELF_DISASSEMBLY')
    return rows


def rv_slot(raw):
    w = int.from_bytes(raw,'little')
    if len(raw)==2 and w&3==2:
        f=w>>13
        if f in (6,7):
            offset=(((w>>9)&15)<<2 | ((w>>7)&3)<<6) if f==6 else (((w>>10)&7)<<3 | ((w>>7)&7)<<6)
            return 'write',offset,4 if f==6 else 8,(w>>2)&31
        if f==3:
            return 'read',((w>>12)&1)<<5 | ((w>>5)&3)<<3 | ((w>>2)&7)<<6,8,(w>>7)&31
    if len(raw)==4 and (w>>15)&31==2:
        f=(w>>12)&7
        if w&127==3 and f in (6,3):
            return 'read',w>>20,4 if f==6 else 8,(w>>7)&31
        if w&127==35 and f in (2,3):
            return 'write',((w>>25)<<5)|((w>>7)&31),4 if f==2 else 8,(w>>20)&31


def rv(rows,probe):
    atom=probe['operation']
    size=atom['width_bits']//8
    seq=probe.get('sequence')
    points=[i for i,(_,b) in enumerate(rows) if b[0]&127==47]
    need(len(points)==(2 if seq else 1),'RV_ATOM_COUNT')
    i=points[0]
    bits=0
    if seq:
        need(points[1]==i+2 and len(rows)>i+4,'LRSC_LAYOUT')
        ins=candidate(b''.join(b for _,b in rows[i:i+4]),base_address=rows[i][0])
        flags=[ins[k][j] for k in ('lrOrderingBits','scOrderingBits') for j in ('aq','rl')]
        need(flags==list(seq['lr_ordering_bits'])+list(seq['sc_ordering_bits']) and
             ins['memoryWidthBits']==size*8 and ins['operation']==atom['rmw_operation'] and
             ins['arithmeticWidthBits']==seq['arithmetic_width_bits'],'LRSC_CONTRACT')
        bits=sum(int(v)<<k for k,v in enumerate(flags))
        end=i+4
    else:
        ins=atomic_instruction(rows[i][1],243)
        need(ins and satisfies(ins,atom,'source'),'RV_AMO')
        end=i+1
    need(ins['inputRegister']==10+probe['roles'][1],'RV_INPUT')
    reload=rv_slot(rows[end][1])
    need(reload and reload[0]=='read' and reload[2]==size,'RV_RELOAD')
    offset=reload[1]
    starts=[k for k,(_,b) in enumerate(rows[:i]) if
            rv_slot(b)==('write',offset,size,10+probe['roles'][0])]
    need(len(starts)==1,'RV_INIT')
    start=starts[0]
    side={}
    address=ins['addressRegister']
    bound=address==2 and offset==0
    for pc,b in rows[start+1:i]:
        slot=rv_slot(b)
        if slot and slot[0]=='write' and (slot[1]>=offset+size or slot[1]+slot[2]<=offset):
            side[pc]=(slot[1]-offset,slot[2])
            continue
        w=int.from_bytes(b,'little')
        # C.ADDI4SPN or ADDI rd,sp,imm
        if len(b)==2 and w&0xe003==0:
            disp=((w>>7)&15)<<6 | ((w>>11)&3)<<4 | ((w>>5)&1)<<3 | ((w>>6)&1)<<2
            need(not bound and disp==offset and disp>0 and 8+((w>>2)&7)==address,'RV_ADDRESS')
        else:
            need(not bound and w&0xfffff==((address<<7)|(2<<15)|19) and
                 w>>20==offset and address!=2,'RV_ADDRESS')
        bound=True
    need(bound and address!=ins['inputRegister'],'RV_BASE')
    return start,end,i if seq else None,points[-1],ins,side,bits


def xd(row):
    pc,b=row
    result,=x.decode(b,pc)
    return result


BITWISE = {'fetch_xor':'xor', 'fetch_and':'and', 'fetch_or':'or'}


def guard_register(raw):
    """Linux x86-64 stack guard load, FS absolute via no-index/no-base SIB."""
    if (len(raw)==9 and raw[0]==0x64 and raw[1] in (0x48,0x4c) and
            raw[2]==0x8b and raw[3]&0xc7==4 and raw[4:]==bytes.fromhex('2528000000')):
        return ((raw[3]>>3)&7) + ((raw[1]&4)<<1)
    return None


def guard_prefix(rows, j, limit, frame, address, width, reg):
    # Only a complete compiler spill followed by destruction of the temporary.
    need(j+2<limit and frame>0 and reg in (0,1,8,9,10,11), 'GUARD_SCOPE')
    spill,clear=xd(rows[j+1]),xd(rows[j+2])
    need(spill['op']=='move' and spill['width']==64 and spill['source']=={'register':reg}
         and spill['destination'].get('base')==4, 'GUARD_SPILL')
    slot=spill['destination']['offset']
    obj=address['offset']
    size=width//8
    need(address['base']==4 and 0<=slot<=frame-8 and 0<=obj<=frame-size
         and (obj+size<=slot or slot+8<=obj), 'GUARD_ALIAS')
    need(clear['op']=='xor' and clear['source']==clear['destination']=={'register':reg},
         'GUARD_CLEAR')


def prefix(rows, limit, width, address, initial, value):
    """Bind ABI values through register copies and a single stack initialization."""
    origins = {initial:'initial', value:'input'}
    start = None
    frame = skip = 0
    guarded = False
    for j,row in enumerate(rows[:limit]):
        if j<skip:
            continue
        reg = guard_register(row[1])
        if reg is not None:
            need(not guarded and start is None, 'GUARD_POSITION')
            guard_prefix(rows,j,limit,frame,address,width,reg)
            origins.pop(reg,None)
            skip,guarded = j+3,True
            continue
        if row[1] == b'\xf3\x0f\x1e\xfa' and j == 0:
            continue
        op = xd(row)
        if op['op'] == 'stack-add' and start is None:
            need(not guarded, 'GUARD_STACK_DRIFT')
            frame -= op['value']
            continue
        need(op['op']=='move' and 'register' in op['source'], 'X86_PREFIX')
        src = op['source']['register']
        dest = op['destination']
        if 'register' in dest:
            rd = dest['register']
            need(rd != 4 and src != 4 and op['width'] >= width, 'X86_COPY_WIDTH')
            origins[rd] = origins.get(src)
        else:
            need(start is None and dest==address and op['width']==width and
                 origins.get(src)=='initial', 'X86_INIT')
            start = j
    need(start is not None, 'X86_INIT_MISSING')
    return start, origins


def bitwise_window(rows, i, atom, initial, value):
    """Prove the retry invariant without assuming any loop-carried temporary."""
    width = atom['width_bits']
    need(i+2 < len(rows) and atom.get('result_semantics')=='old_value','BITWISE_SCOPE')
    c,branch = xd(rows[i]),xd(rows[i+1])
    need(c['op']=='cas' and c['locked'] and c['width']==width and
         branch['op']=='branch' and not branch['equal'], 'BITWISE_CAS')
    loop = next((j for j,(pc,_) in enumerate(rows[:i]) if pc==branch['target']),-1)
    need(2 <= loop < i and c['address']['base']==4, 'BITWISE_BACKEDGE')
    load = loop-1
    while load>0 and rows[load][1] in (b'\x90', b'\x66\x90', b'\x0f\x1f\x00',
                                     b'\x0f\x1f\x40\x00', b'\x0f\x1f\x44\x00\x00'):
        load -= 1
    first = xd(rows[load])
    address = c['address']
    need(first['op']=='move' and first['source']==address and
         first['destination']=={'register':0} and first['width']==width, 'BITWISE_LOAD')
    start,origins = prefix(rows,load,width,address,initial,value)
    body = [xd(r) for r in rows[loop:i]]
    written = set()
    for op in body:
        need(op['op'] in ('move',BITWISE[atom['rmw_operation']]) and
             op['width']==width and 'register' in op['source'] and
             'register' in op['destination'] and op['destination']['register'] not in (0,4),
             'BITWISE_BODY')
        written.add(op['destination']['register'])
    # On entry and after every failed CMPXCHG, accumulator = current old value.
    # Only untouched inputs survive arbitrary retries. Rebuild all other values.
    terms = {r:'input' for r,v in origins.items() if v=='input' and r not in written}
    terms[0] = 'old'
    for op in body:
        rd,rs = op['destination']['register'],op['source']['register']
        need(rs in terms, 'BITWISE_SOURCE')
        if op['op']=='move':
            terms[rd]=terms[rs]
        else:
            need({terms.get(rd),terms[rs]}=={'old','input'}, 'BITWISE_OPERANDS')
            terms[rd]='desired'
    need(terms.get(c['desired'])=='desired', 'BITWISE_DESIRED')
    end = i+2
    reload = xd(rows[end])
    need(reload['op']=='move' and reload['source']==address and reload['width']==width
         and 'register' in reload['destination'] and reload['destination']['register']!=4,
         'BITWISE_RELOAD')
    ins = dict(operation=atom['rmw_operation'],width=width,resultRegister=0,
               mechanism='x86-locked-cas-loop',ordering='ordinary-memory-full-order')
    need(satisfies(ins,atom,'target'), 'BITWISE_OPERATION')
    return start,end,loop,i,ins,{},0,rows[load][0]


def target(rows,probe):
    atom=probe['operation']
    width=atom['width_bits']
    seq=probe.get('sequence')
    from . import l3_extrema_window
    if not seq and atom['rmw_operation'] in l3_extrema_window.EXTREMA_RELATIONS:
        return l3_extrema_window.target(rows,probe)
    registers=(7,6,2)
    value=registers[probe['roles'][1]]
    if seq:
        sites=[j for j,(_,b) in enumerate(rows) if re.match(rb'\xf0[\x40-\x4f]?\x0f\xb1',b)]
        need(len(sites)==1,'CAS_COUNT')
        i=sites[0]
        c=xd(rows[i]); branch=xd(rows[i+1])
        need(c['op']=='cas' and c['locked'] and c['width']==width and
             branch['op']=='branch' and not branch['equal'],'CAS_BRANCH')
        loop=[pc for pc,_ in rows].index(branch['target'])
        need(2<=loop<i,'CAS_LOOP')
        start=loop-2
        address=c['address']
        load=xd(rows[start+1])
        need(load['op']=='move' and load['source']==address and load['destination']=={'register':0}
             and load['width']==width,'CAS_LOAD')
        from .l3_lrsc_machine import target_step, expression, low
        state=x.state(probe['roles'][2],probe['roles'][1])
        for epoch in range(2):
            old=('old',epoch,width)
            x.write_register(state,0,old,width)
            for row in rows[loop:i]:
                op=xd(row)
                need(op['op'] in ('move','sext32','add','sub','and','or','xor') and
                     'register' in op['destination'] and op['destination']['register']!=4 and
                     'register' in op['source'],'CAS_BODY')
                target_step(state,op,region=True)
            need(low(x.read_register(state,0,width),width)==old and
                 low(x.read_register(state,c['desired'],width),width)==
                 expression(atom['rmw_operation'][6:],old,state['input'],width),'CAS_VALUE')
        end=i+2
        while end<len(rows):
            r=xd(rows[end])
            if r['op']=='move' and 'constant' in r['source'] and r['destination'].get('register')!=4:
                end+=1
            else:break
        ins=dict(mechanism='x86-locked-cas-loop',width=width,operation=atom['rmw_operation'])
    else:
        sites=[(j,atomic_instruction(b,62)) for j,(_,b) in enumerate(rows)]
        sites=[(j,m) for j,m in sites if m]
        cas=[j for j,(_,b) in enumerate(rows) if re.match(rb'(?:\xf0)?[\x40-\x4f]?\x0f\xb1',b)]
        initial=registers[probe['roles'][0]]
        if atom['rmw_operation'] in BITWISE and not sites:
            need(len(cas)==1,'X86_CAS_COUNT')
            return bitwise_window(rows,cas[0],atom,initial,value)
        need(len(sites)==1 and not cas,'X86_ATOM_COUNT')
        i,ins=sites[0]
        need(satisfies(ins,atom,'target'),'X86_RMW_SEMANTICS')
        address={'base':ins['addressRegister'],'offset':ins['displacement']}
        start,end,loop=i-1,i+1,None
        if ins['inputRegister']!=value or i!=1:
            start,origins=prefix(rows,i,width,address,initial,value)
            need(origins.get(ins['inputRegister'])=='input','X86_RMW_INPUT')
    need(start>=0 and end<len(rows) and address['base']==4,'X86_STACK')
    init=xd(rows[start]); reload=xd(rows[end])
    need(init['op']==reload['op']=='move' and init['destination']==address==reload['source']
         and init['width']==reload['width']==width and
         init['source']=={'register':registers[probe['roles'][0]]},'X86_SLOT')
    return start,end,loop,i,ins,{},0


def window(rows,probe,side):
    start,end,loop,i,ins,side_stores,bits,*initial_read=(rv if side=='source' else target)(rows,probe)
    pcs=[p for p,_ in rows]
    stop=pcs[end]+len(rows[end][1])
    need(end+1<len(rows) and pcs[end+1]==stop,'RELOAD_EXIT')
    body=dict(region=dict(start=pcs[start],end=stop,exits=[stop]),side=side,
              pcs=pcs[start:end+1],retryPCs=pcs[loop:i+2] if loop is not None else [],
              atomicPC=pcs[i],instruction=ins,otherStores={str(k):list(v) for k,v in side_stores.items()},
              orderingBits=bits,byteWindow=b''.join(b for _,b in rows[start:end+1]).hex())
    if initial_read:
        body['initialReadPC'], = initial_read
    return dict(body,windowIdentity=identity(body))

