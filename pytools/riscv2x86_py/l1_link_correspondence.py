"""Byte-complete ET_REL to linked-function correspondence for explicit relocations.

This is a static origin certificate, not dynamic symbol selection, callee effects,
compiler refinement, or permission to read arbitrary image memory. Unknown linker
transformations remain unsupported; no relocated byte is ignored.
"""
import struct
from . import native_captured_deployment as d
from .l1_machine_relation import Unsupported


def reject(code):
    raise Unsupported('L1_LINK_' + code)


def sections(raw):
    offset=struct.unpack_from('<Q',raw,40)[0]
    stride,count=struct.unpack_from('<HH',raw,58)
    if stride!=64 or offset+count*stride>len(raw):reject('SECTION_TABLE_REQUIRED')
    return [struct.unpack_from('<IIQQQQIIQQ',raw,offset+i*stride) for i in range(count)]


def signed(value,bits):
    return value-(1<<bits) if value & (1<<(bits-1)) else value


def rv_delta(word,kind):
    if kind==16:
        return signed(((word>>31)<<12)|(((word>>7)&1)<<11)|(((word>>25)&63)<<5)|(((word>>8)&15)<<1),13)
    if kind==17:
        return signed(((word>>31)<<20)|(((word>>12)&255)<<12)|(((word>>20)&1)<<11)|(((word>>21)&1023)<<1),21)
    if kind==44:
        return signed((((word>>12)&1)<<8)|(((word>>10)&3)<<3)|(((word>>5)&3)<<6)|(((word>>3)&3)<<1)|(((word>>2)&1)<<5),9)
    if kind==45:
        return signed((((word>>12)&1)<<11)|(((word>>11)&1)<<4)|(((word>>9)&3)<<8)|(((word>>8)&1)<<10)|(((word>>7)&1)<<6)|(((word>>6)&1)<<7)|(((word>>3)&7)<<1)|(((word>>2)&1)<<5),12)
    reject('BRANCH_RELOCATION_UNSUPPORTED')


def prove(raw, symbol, elf, facts, linked_raw):
    from .program_machine_inventory import function_region, _rv_instruction_bytes
    linked_elf,base,linked=function_region(linked_raw,subject=facts['functionSubject'])
    if linked_elf['machine']!=elf['machine']:reject('IMAGE_ARCHITECTURE_MISMATCH')
    if d.identity(linked.hex())!=facts['codeDigest'] or len(linked)!=facts['byteSize']:
        reject('INVENTORY_BYTES_MISMATCH')
    ss=sections(raw);ls=sections(linked_raw);section=ss[symbol['sectionIndex']]
    start=symbol['value'];end=start+symbol['size']
    code=raw[section[4]+start:section[4]+end]
    rels=[]
    # Join relocation target section by the symbol table's numeric sh_info.
    for sec in ss:
        if sec[1] not in (4,9) or sec[7]!=symbol['sectionIndex']:continue
        if sec[1]!=4 or sec[9]!=24:reject('EXPLICIT_ADDEND_REQUIRED')
        for place in range(sec[4],sec[4]+sec[5],24):
            offset,info,addend=struct.unpack_from('<QQq',raw,place)
            if start<=offset<end:
                symbols=[s for s in elf['staticSymbols'] if s['tableIndex']==sec[6] and s['entryIndex']==info>>32]
                if len(symbols)!=1:reject('RELOCATION_SYMBOL_REQUIRED')
                rels.append({'offset':offset-start,'type':info&0xffffffff,'addend':addend,'symbol':symbols[0]})
    primary={}
    relax=set()
    for r in rels:
        if elf['machine']==243 and r['type']==51:
            if r['offset'] in relax or r['addend']!=0 or r['symbol']['entryIndex']!=0:reject('RELAX_MARKER_INVALID')
            relax.add(r['offset']);continue
        if r['offset'] in primary:reject('OVERLAPPING_RELOCATIONS')
        primary[r['offset']]=r
    if relax-set(primary):reject('UNPAIRED_RELAX_MARKER')
    mapping={};units=[];i=j=0
    while i<len(code):
        mapping[i]=base+j
        r=primary.get(i)
        if elf['machine']==243:
            width=_rv_instruction_bytes(code[i:i+2])
            if width is None or i+width>len(code):reject('OBJECT_INSTRUCTION_WIDTH_REQUIRED')
            take=width;out=width
            if r and r['type'] in (18,19):
                if i+8>len(code):reject('CALL_PAIR_REQUIRED')
                a,b=struct.unpack_from('<II',code,i)
                if a&127!=0x17 or b&0x707f!=0x67 or (a>>7)&31!=(b>>15)&31:
                    reject('CALL_PAIR_REQUIRED')
                take=8
                half=int.from_bytes(linked[j:j+2],'little')
                eligible=((a>>7)&31,(b>>7)&31) in ((1,1),(6,0))
                if i in relax and eligible and half&0xe003==0xa001 and (b>>7)&31==0:out=2
                elif i in relax and eligible and int.from_bytes(linked[j:j+4],'little')&127==0x6f:out=4
                else:out=8
        elif elf['machine']==62:
            # x86 relocation fields are fixed width; layout cannot change.
            take=out=1
        else:reject('ARCHITECTURE_UNSUPPORTED')
        if j+out>len(linked):reject('FUNCTION_LAYOUT_MISMATCH')
        units.append((i,j,take,out));i+=take;j+=out
    mapping[len(code)]=base+j
    if j!=len(linked):reject('FUNCTION_LAYOUT_MISMATCH')
    masks=bytearray(len(code));checks=[]
    symbols=linked_elf['staticSymbols']+linked_elf['dynamicSymbols']

    def target(r,address,bias=0):
        s=r['symbol'];offset=s['value']+r['addend']+bias
        if s['defined'] and s['sectionIndex']==symbol['sectionIndex'] and start<=offset<end and (s['type']!=2 or s['name']==symbol['name']):
            expected=mapping.get(offset-start)
            if expected is None or address!=expected:reject('LOCAL_TARGET_MISMATCH')
            return 'mapped-function-boundary'
        named={q['value'] for q in symbols if q['name']==s['name'] and q['defined'] and s['name']}
        # A PLT entry establishes static reference identity only.
        named.update(t['entryAddress'] for t in facts.get('externalTransferIdentities',[])
                     if t.get('staticTargetIdentityChecked') and t.get('symbol',{}).get('name')==s['name'])
        if address-r['addend']-bias in named:return 'linked-symbol-or-checked-trampoline'
        # SHF_MERGE|SHF_STRINGS permits string pooling. Compare the complete
        # referenced NUL-terminated unit in file-backed nonwritable storage.
        if not s['defined'] or not 0<s['sectionIndex']<len(ss):reject('TARGET_IDENTITY_REQUIRED')
        sec=ss[s['sectionIndex']]
        if sec[1]!=1 or sec[2]&0x31!=0x30 or sec[9]!=1 or not 0<=offset<sec[5]:
            reject('TARGET_IDENTITY_REQUIRED')
        stop=raw.find(b'\0',sec[4]+offset,sec[4]+sec[5])
        if stop<0:reject('STRING_UNIT_REQUIRED')
        value=raw[sec[4]+offset:stop+1]
        rows=[q for q in ls if q[1]==1 and q[2]&2 and not q[2]&5
              and q[3]<=address and address+len(value)<=q[3]+q[5]]
        if len(rows)!=1:reject('READONLY_REFERENT_MAPPING_REQUIRED')
        q=rows[0];at=q[4]+address-q[3]
        if linked_raw[at:at+len(value)]!=value:reject('READONLY_REFERENT_BYTES_MISMATCH')
        if any(address<=q['offset']<address+len(value) for q in linked_elf['relocations']):reject('DYNAMIC_REFERENT_RELOCATION')
        return 'mergeable-string-unit-bytes'

    def mask(offset,width,bits):
        if offset<0 or offset+width>len(code):reject('RELOCATION_RANGE_INVALID')
        for n in range(width):
            value=(bits>>(n*8))&255
            if masks[offset+n]&value:reject('OVERLAPPING_RELOCATION_BITS')
            masks[offset+n]|=value

    loc={i:(j,take,out) for i,j,take,out in units}
    for off,r in sorted(primary.items()):
        kind=r['type'];p=mapping.get(off)
        if elf['machine']==62:
            if kind not in (2,4) or off+4>len(code):reject('RELOCATION_UNSUPPORTED:'+str(kind))
            p=base+off;disp=int.from_bytes(linked[off:off+4],'little',signed=True)
            # RIP refers to the actual instruction end. A disp32 may precede
            # another immediate; adding a fixed four would reject valid code.
            containing=[q for q in facts['instructions']
                        if q['address']<=p and p+4<=q['address']+q['size']]
            if len(containing)!=1:reject('RELOCATION_INSTRUCTION_RANGE_REQUIRED')
            instruction=containing[0];bias=instruction['address']+instruction['size']-p
            identity=target(r,p+disp+bias,bias)
            mask(off,4,0xffffffff)
        elif kind in (18,19):
            if off not in loc:reject('RELOCATION_INSTRUCTION_BOUNDARY_REQUIRED')
            j,take,out=loc[off];a,b=struct.unpack_from('<II',code,off);rd=(b>>7)&31
            if out==8:
                x,y=struct.unpack_from('<II',linked,j)
                if (x&0xfff)!=(a&0xfff) or (y&0xfffff)!=(b&0xfffff):reject('CALL_OPCODE_MISMATCH')
                dest=p+signed(x&0xfffff000,32)+signed(y>>20,12)
            elif out==4:
                x=int.from_bytes(linked[j:j+4],'little')
                if x&0xfff!=(rd<<7)|0x6f:reject('CALL_RELAXATION_REGISTER_MISMATCH')
                dest=p+rv_delta(x,17)
            else:dest=p+rv_delta(int.from_bytes(linked[j:j+2],'little'),45)
            identity=target(r,dest);mask(off,8,(1<<64)-1)
        elif kind in (16,17,44,45):
            if off not in loc:reject('RELOCATION_INSTRUCTION_BOUNDARY_REQUIRED')
            j,take,out=loc[off];width=2 if kind in (44,45) else 4
            if take!=width or out!=width:reject('RELOCATION_INSTRUCTION_WIDTH_REQUIRED')
            bits={16:0xfe000f80,17:0xfffff000,44:0x1c7c,45:0x1ffc}[kind]
            x=int.from_bytes(linked[j:j+width],'little')
            valid=(x&127==0x63 if kind==16 else x&127==0x6f if kind==17 else
                   x&0xc003==0xc001 if kind==44 else x&0xe003==0xa001)
            if not valid:reject('BRANCH_OPCODE_REQUIRED')
            identity=target(r,p+rv_delta(x,kind));mask(off,width,bits)
        elif kind in (23,24,25):
            if off not in loc:reject('RELOCATION_INSTRUCTION_BOUNDARY_REQUIRED')
            j,take,out=loc[off]
            if take!=4 or out!=4:reject('RELOCATION_INSTRUCTION_WIDTH_REQUIRED')
            if kind==23:
                if int.from_bytes(code[off:off+4],'little')&127!=0x17:reject('PCREL_HIGH_OPCODE_REQUIRED')
                mask(off,4,0xfffff000);identity='paired-high-field'
                if not any(q['type'] in (24,25) and q['symbol']['sectionIndex']==symbol['sectionIndex']
                           and q['symbol']['value']==start+off for q in primary.values()):reject('PCREL_LOW_PAIR_REQUIRED')
            else:
                s=r['symbol'];hi=s['value']-start
                high=primary.get(hi)
                if s['sectionIndex']!=symbol['sectionIndex'] or r['addend']!=0 or not high or high['type']!=23:
                    reject('PCREL_HIGH_PAIR_REQUIRED')
                x=int.from_bytes(linked[loc[hi][0]:loc[hi][0]+4],'little');y=int.from_bytes(linked[j:j+4],'little')
                low=(y>>20) if kind==24 else ((y>>25)<<5)|((y>>7)&31)
                dest=mapping[hi]+signed(x&0xfffff000,32)+signed(low,12)
                identity=target(high,dest);mask(off,4,0xfff00000 if kind==24 else 0xfe000f80)
        else:reject('RELOCATION_UNSUPPORTED:'+str(kind))
        checks.append({'objectOffset':off,'type':kind,'symbol':r['symbol']['name'],'targetIdentity':identity})
    for i,j,take,out in units:
        if take!=out:
            if i not in primary or primary[i]['type'] not in (18,19):reject('UNCHECKED_LAYOUT_CHANGE')
            continue
        for k in range(take):
            if (code[i+k]^linked[j+k]) & (255^masks[i+k]):reject('UNRELOCATED_BYTES_CHANGED')
    return {'schemaVersion':'riscv2x86.object-link-correspondence.v1',
            'objectCodeDigest':d.identity(code.hex()),'linkedCodeDigest':facts['codeDigest'],
            'objectBytes':len(code),'linkedBytes':len(linked),'relocationChecks':checks,
            'instructionOffsetMap':[[i,p] for i,p in sorted(mapping.items())],
            'runtimeBindingVerified':False,'calleeEffectsVerified':False,
            'scope':'static-relocated-function-origin-not-program-or-call-effect-proof'}
