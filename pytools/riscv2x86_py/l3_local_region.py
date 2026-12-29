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
        need(len(sites)==1,'X86_ATOM_COUNT')
        i,ins=sites[0]
        need(satisfies(ins,atom,'target') and ins['inputRegister']==value,'X86_RMW')
        start,end,loop=i-1,i+1,None
        address={'base':ins['addressRegister'],'offset':ins['displacement']}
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
