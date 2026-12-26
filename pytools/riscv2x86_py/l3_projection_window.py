"""Bounded -O0 projection windows. The anchor and subject share one capture."""
from .l3_region_projection import require, validate_projection
from .l3_local_region import instructions, rv_slot
from .l3_trace_support import Elf, digest, run
from .l3_control_deployment import region_of
from .l3_projected_observation import check_events


def local_offset(binary, name, pc, projection, fn):
    from elftools.elf.elffile import ELFFile
    from elftools.dwarf.dwarf_expr import DWARFExprParser
    from .phase6f_renderer import VirtualPrivateFrameRecipe

    if projection['domain'] == 'private-frame':
        stem = VirtualPrivateFrameRecipe.storage_identifier
        def matches(s):
            return s.startswith(stem) and not s[len(stem):].strip('_')
    else:
        decl = fn['l2OperandBoundary']['declarations'][projection['objectIdentity']]
        def matches(s):
            return s == decl['name']
    with binary.open('rb') as stream:
        dwarf = ELFFile(stream).get_dwarf_info()
        parse = DWARFExprParser(dwarf.structs).parse_expr
        def named(die):
            return die.attributes['DW_AT_name'].value.decode()
        def descendants(die):
            for child in die.iter_children():
                yield child
                yield from descendants(child)
        funcs = [d for cu in dwarf.iter_CUs() for d in cu.iter_DIEs()
                 if d.tag == 'DW_TAG_subprogram' and 'DW_AT_low_pc' in d.attributes
                 and d.attributes['DW_AT_low_pc'].value == pc and named(d) == name]
        require(len(funcs) == 1, 'DEBUG_FUNCTION')
        func = funcs[0]
        require(bytes(func.attributes['DW_AT_frame_base'].value) == b'\x9c', 'CFA_REQUIRED')
        variables = [d for d in descendants(func) if d.tag == 'DW_TAG_variable'
                     and 'DW_AT_name' in d.attributes and matches(named(d))]
        require(len(variables) == 1, 'DEBUG_OBJECT')
        obj = variables[0]
        typ = obj.get_DIE_from_attribute('DW_AT_type')
        require(typ.tag == 'DW_TAG_array_type', 'DEBUG_ARRAY')
        bounds, = [d for d in typ.iter_children() if d.tag == 'DW_TAG_subrange_type']
        element = typ.get_DIE_from_attribute('DW_AT_type')
        while element.tag == 'DW_TAG_typedef':
            element = element.get_DIE_from_attribute('DW_AT_type')
        size = element.attributes['DW_AT_byte_size'].value
        require(size * (1 + bounds.attributes['DW_AT_upper_bound'].value) ==
                projection['objectBytes'], 'DEBUG_SIZE')
        loc = obj.attributes['DW_AT_location']
        require(loc.form == 'DW_FORM_exprloc', 'DEBUG_LOCATION')
        op, = parse(loc.value)
        require(op.op_name == 'DW_OP_fbreg' and op.args[0]+projection['objectBytes'] <= 0,
                'DEBUG_OFFSET')
        return op.args[0]


def sp_delta(raw):
    w = int.from_bytes(raw, 'little')
    if len(raw) == 4 and w & 0xfffff == 0x10113:
        return int.from_bytes(raw, 'little', signed=True) >> 20
    if len(raw) == 2:
        if w & 0xef83 == 0x0101:
            return ((w >> 2) & 31) - ((w >> 12) & 1)*32
        if w & 0xef83 == 0x6101:
            return (((w >> 6 & 1)<<4) | ((w >> 2 & 1)<<5) |
                    ((w >> 5 & 1)<<6) | ((w >> 3 & 3)<<7)) - (w >> 12 & 1)*512
    raise ValueError('L3_REGION_SP_ADJUSTMENT')


def frame_window(rows, offset, projection):
    """Resolve a unique direct or LEA-derived slot without using observed addresses."""
    validate_projection(projection)
    require(projection['domain'] == 'private-frame', 'FRAME_REQUIRED')
    access = projection['accesses'][0]
    disp = offset + 16 + access['offset']
    def matches(raw, opcode):
        rex = raw[0] if 0x40 <= raw[0] <= 0x4f else 0
        if rex:
            raw = raw[1:]
        if (rex & 1 or (8 if rex & 8 else 4) != access['widthBytes']
                or len(raw) not in (3,6) or raw[0] != opcode
                or raw[1] & 0xc7 != (0x45 if len(raw)==3 else 0x85)):
            return False
        return int.from_bytes(raw[2:], 'little', signed=True) == disp
    found = [(a,c) for (a,x),(_,y),(c,_) in zip(rows,rows[1:],rows[2:])
             if matches(x,0x89) and matches(y,0x8b)]
    # GCC also lowers nonzero offsets via LEA, ADD, a temporary reload,
    # and a register-indirect access. Decode only that closed def-use chain.
    def indirect(i, store):
        rex,op = split(rows[i][1])
        if (len(op)!=2 or op[0]!=(0x89 if store else 0x8b) or
                op[1]&0xc0 or op[1]&7 in (4,5) or
                (8 if rex&8 else 4)!=access['widthBytes']):
            return False
        addr=(op[1]&7)+8*(rex&1)
        j=i-1
        if store:
            value=((op[1]>>3)&7)+2*(rex&4)
            r,x=split(rows[j][1])
            if (value==addr or len(x) not in (3,6) or x[0]!=0x8b or
                    x[1]&0xc7!=(0x45 if len(x)==3 else 0x85) or r&1 or
                    ((x[1]>>3)&7)+2*(r&4)!=value or
                    (8 if r&8 else 4)!=access['widthBytes']):
                return False
            j-=1
        r,x=split(rows[j][1])
        if (not r&8 or len(x) not in (3,6) or x[0]!=(0x83 if len(x)==3 else 0x81)
                or x[1]&0xf8!=0xc0 or (x[1]&7)+8*(r&1)!=addr):
            return False
        add=int.from_bytes(x[2:],'little',signed=True)
        r,x=split(rows[j-1][1])
        return (r&8 and not r&1 and len(x) in (3,6) and x[0]==0x8d and
                x[1]&0xc7==(0x45 if len(x)==3 else 0x85) and
                ((x[1]>>3)&7)+2*(r&4)==addr and
                int.from_bytes(x[2:],'little',signed=True)+add==disp)

    def split(raw):
        return (raw[0],raw[1:]) if 0x40<=raw[0]<=0x4f else (0,raw)

    for i in range(3,len(rows)-4):
        if indirect(i,True) and indirect(i+3,False):
            found.append((rows[i][0],rows[i+4][0]))
    require(len(found) == 1, 'PRIVATE_SLOT_NOT_UNIQUE')
    return found[0]


def plan(work, fn, projection, side):
    validate_projection(projection)
    name = fn['name']
    elf = Elf(work/'marked')
    rv = side == 'source'
    require(elf.type == 2 and elf.machine == (243 if rv else 62)
            and elf.code(name) == Elf(work/'plain').code(name), 'CODE_CHANGED')
    tool = 'riscv64-linux-gnu-objdump' if rv else 'objdump'
    rows = instructions(elf,name,run([tool,'-w','-d','marked'],work,'listing').stdout)
    entry = rows[0][0]
    if rv:
        delta = sp_delta(rows[0][1])
        anchor = next(((pc,x) for pc,b in rows[1:5] if (x:=rv_slot(b))
                       and x[0]=='write' and x[2:]==(8,8)), None)
        require(delta < 0 and delta%16 == 0 and anchor is not None
                and 0 <= anchor[1][1] <= -delta-8, 'RV_PROLOGUE')
        anchor_pc, anchor_offset = anchor[0], delta+anchor[1][1]
        # Only accept saved-register stores between the allocation and anchor.
        for pc,raw in rows[1:]:
            if pc == anchor_pc:
                break
            slot = rv_slot(raw)
            require(slot and slot[0]=='write' and slot[2]==8 and 0<=slot[1]<=-delta-8,
                    'RV_PREFIX')
    else:
        require(rows[0][1]==b'\x55' and rows[1][1]==b'\x48\x89\xe5', 'X86_PROLOGUE')
        anchor_pc, anchor_offset = entry, -16
    private = projection['domain']=='private-frame'
    if rv or not private:
        region = region_of(elf,name,False)
        start,end = region['start'],region['end']
    if rv and private:
        block = [b for pc,b in rows if start<=pc<end]
        size = projection['objectBytes']
        require(len(block)==4 and sp_delta(block[0])==-size and sp_delta(block[-1])==size,
                'PRIVATE_SP')
        offset = delta-size
    else:
        debug = work/'layout'
        require(Elf(debug).code(name)==elf.code(name), 'DEBUG_CODE_CHANGED')
        offset = local_offset(debug,name,Elf(debug).symbol(name)[0],projection,fn)
        if private:
            start,end = frame_window(rows,offset,projection)
    pcs = [pc for pc,_ in rows if entry<=pc<end]
    require(anchor_pc < start and start in pcs and end in dict(rows) and len(pcs)<=128,
            'WINDOW_BOUNDS')
    require(offset+projection['objectBytes']<=anchor_offset,
            'ANCHOR_ALIAS')
    return dict(start=start,end=end,anchorPC=anchor_pc,anchorOffset=anchor_offset,
                objectOffset=offset,pcs=pcs,binaryDigest=digest(work/'marked'),
                layoutDigest=None if rv and private else digest(work/'layout'))


def compare(projection, raw, window, count):
    start,end = window['start'],window['end']
    bases,paths,memory = [],[],[]
    require(count>0 and window['anchorPC']<start and start in window['pcs']
            and len(raw['paths'])==count and all(type(m['sample']) is int and
            0<=m['sample']<count for m in raw['memory']), 'CAPTURE_MEMBERS')
    for i,path in enumerate(raw['paths']):
        require(path['pcs']==window['pcs'] and path['exit']==end, 'PREFIX_PATH')
        events = [m for m in raw['memory'] if m['sample']==i]
        anchors = [m for m in events if m['pc']==window['anchorPC']]
        require(len(anchors)==1 and anchors[0]['size']==8 and anchors[0]['access']=='write',
                'STACK_ANCHOR')
        cfa = anchors[0]['address']-window['anchorOffset']
        require(0<cfa<2**64 and cfa%16==0, 'STACK_CFA')
        base = cfa+window['objectOffset']
        require(base%projection['accesses'][0]['widthBytes']==0, 'OBJECT_ALIGNMENT')
        bases.append(base)
        paths.append(dict(pcs=[pc for pc in path['pcs'] if pc>=start],exit=end))
        memory.extend(m for m in events if m['pc']>=start)
    result = check_events(projection,dict(paths=paths,memory=memory),
                          dict(start=start,end=end),count,bases=bases)
    return result,bases
