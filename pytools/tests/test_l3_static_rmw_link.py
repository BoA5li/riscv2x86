"""ELF64 fixtures for local AMO and LR/SC. No cross toolchain needed for replay."""
from struct import pack
import shutil

import pytest

from riscv2x86_py import l3_bound_observer as obs
from riscv2x86_py import l3_projection_link as link

BASE = 0x103ea
GUARD = 0x6fba0
# Each input contains the original code, linked code and failure handler address.
PAIRS = [
    ('b707000003b70700011106ec3ae42ac258002f25b70883664100226783b7070014e26315f700e2600561828097000000e7800000',
     'b707070003b707ba011106ec3ae42ac258002f25b70883664100226783b707ba14e26315f700e2600561828097400100e780c08b', 0x23cd2),
    ('b707000003b70700011106ec3ae42ac258002f25b70e83664100226783b7070014e26315f700e2600561828097000000e7800000',
     'b707070003b707ba011106ec3ae42ac258002f25b70e83664100226783b707ba14e26315f700e2600561828097400100e780c08b', 0x23cd2),
    ('b707000003b70700011106ec2ac23ae454002fa506103b07b5002fa8e618e31a08fe83664100226783b7070014e26315f700e2600561828097000000e7800000',
     'b707070003b707ba011106ec2ac23ae454002fa506103b07b5002fa8e618e31a08fe83664100226783b707ba14e26315f700e2600561828097400100e780c08b', 0x23cde),
    ('b707000003b70700011106ec2ae03ae42f3501143307b500af36e11af5fa8266226783b7070014e26315f700e2600561828097000000e7800000',
     'b707070003b707ba011106ec2ae03ae42f3501143307b500af36e11af5fa8266226783b707ba14e26315f700e2600561828097400100e780e08b', 0x23cda),
    ('b707000003b70700011106ec2ae03ae42f3501103307b500af36e118f5fa8266226783b7070014e26315f700e2600561828097000000e7800000',
     'b707070003b707ba011106ec2ae03ae42f3501103307b500af36e118f5fa8266226783b707ba14e26315f700e2600561828097400100e780e08b', 0x23cda),
]


def image(path, code, handler=None, *, bad_label=False, bad_type=False, wrong_reloc=False):
    """Write an ET_REL with section-relative symbols or a static ET_EXEC with two LOADs."""
    linked = handler is not None
    base = BASE if linked else 0
    size = len(code)
    names = bytearray(b'\0')
    def name(s):
        pos = len(names)
        names.extend(s.encode()+b'\0')
        return pos

    def sym(label, info, section, value, length):
        return pack('<IBBHQQ', name(label), info, 0, section, value, length)

    retry = {64:18, 58:16}.get(size)
    symbols = (bytes(24) + sym('error',0,1,base+size-8,0)
               + sym('retry',0,1,base+(retry or 0)+2*bad_label,0)
               + sym('entry',18,1,base,size)
               + sym('__stack_chk_guard',17 if linked else 16,2 if linked else 0,
                     GUARD if linked else 0,8 if linked else 0)
               + sym('__stack_chk_fail', (17 if bad_type else 18) if linked else 16,
                     1 if linked else 0,handler or 0,4 if linked else 0))
    rels = [(0,26,4),(4,27,4),(size-24,27,4),(size-18,16,1),(size-8,18,5)]
    if retry:
        rels.append((retry+12,44 if size==58 else 16,2))
    if wrong_reloc:
        rels[2] = (size-24,27,5)
    records = bytearray()
    for pos,kind,idx in sorted(rels):
        records.extend(pack('<QQq',pos,idx<<32|kind,0))
        if kind in (18,26,27):
            records.extend(pack('<QQq',pos,51,0))

    text = code if not linked else code.ljust(handler-BASE, b'\0') + bytes.fromhex('13000000')
    data = bytearray(256)
    sections = [bytes(64)]
    def section(label, kind, flags, addr, payload, ref=0, info=0, stride=0):
        data.extend(bytes(-len(data)%8))
        offset = len(data)
        sections.append(pack('<IIQQQQIIQQ',name(label),kind,flags,addr,offset,len(payload),
                             ref,info,1,stride))
        data.extend(payload)
        return offset
    t = section('.text',1,6,base,text)
    d = section('.data',1,3,GUARD if linked else 0,bytes(8))
    section('.symtab',2,0,0,symbols,4,3,24)
    if not linked:
        reloc_name = name('.rela.text')
    name_index = name('.strtab')
    offset = len(data)
    data.extend(names)
    sections.append(pack('<IIQQQQIIQQ',name_index,3,0,0,offset,len(names),0,0,1,0))
    if not linked:
        sections.append(pack('<IIQQQQIIQQ',reloc_name,4,0,0,len(data),len(records),3,1,1,24))
        data.extend(records)
    data[:64] = pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01',2 if linked else 1,
                     243,1,base,64 if linked else 0,len(data),5,64,56,2 if linked else 0,64,len(sections),4)
    if linked:
        data[64:120] = pack('<IIQQQQQQ',1,5,t,BASE,BASE,len(text),len(text),1)
        data[120:176] = pack('<IIQQQQQQ',1,6,d,GUARD,GUARD,8,8,1)
    path.write_bytes(data+b''.join(sections))
    return obs.Elf(path)


@pytest.mark.parametrize('a,b,handler', PAIRS, ids=['swap','swap-aqrl','lrsc32','lrsc64-ordered','lrsc64'])
def test_static_guard(tmp_path,a,b,handler):
    old, new = bytes.fromhex(a), bytes.fromhex(b)
    start = 12 if len(old)!=52 else 14
    region = dict(start=BASE+start,end=BASE+len(old)-26)
    def accepts(o=old,n=new,h=handler,subject=region,bad_type=False,**kwargs):
        return obs._function_matches(image(tmp_path/'original',o,**kwargs),
                                     image(tmp_path/'linked',n,h,bad_type=bad_type),'entry',subject)
    assert accepts()
    assert not accepts(h=handler+2)
    assert not accepts(bad_type=True)
    assert not accepts(wrong_reloc=True)
    assert not accepts(subject=dict(start=BASE,end=region['end']))
    if len(old)!=52:
        assert not accepts(bad_label=True)
    # Identical clobber in BOTH images still destroys the high address provenance.
    def clobber(code):
        return code[:8] + bytes.fromhex('8547') + code[10:]  # c.li a5,1
    assert not accepts(clobber(old),clobber(new))
    for pos in (2,7,16,19,len(old)-27,len(old)-21,len(old)-6,len(old)-1):
        assert not accepts(n=new[:pos]+bytes([new[pos]^1])+new[pos+1:])


@pytest.mark.skipif(not shutil.which('riscv64-linux-gnu-gcc'),reason='RV64 GCC unavailable')
def test_real_static_guard(tmp_path):
    (tmp_path/'probe.c').write_text("""
    __attribute__((noinline)) unsigned int test(unsigned int x, unsigned int y) {
        volatile unsigned int slot = x;
        __asm__ volatile ("amoswap.w %0,%2,%1" : "=r"(x), "+A"(slot) : "r"(y) : "memory");
        return x + slot;
    }
    int main(void) { return test(1, 2); }
    """)
    flags = ['riscv64-linux-gnu-gcc','-O2','-march=rv64gc','-mabi=lp64d',
             '-fstack-protector-all','-fno-pic','-fno-pie']
    obs.run([*flags,'-c','probe.c','-o','probe.o'],tmp_path,'compile')
    obs.run([*flags,'-static','-no-pie','-Wl,--no-relax','probe.o','-o','probe'],tmp_path,'link')
    obj, exe = obs.Elf(tmp_path/'probe.o'), obs.Elf(tmp_path/'probe')
    code = obj.code('test')
    pos, = [i for i in link._boundaries(code) if code[i]&127 == 47]
    pc = exe.symbol('test')[0]+pos
    assert code != exe.code('test')
    assert obs._function_matches(obj,exe,'test',dict(start=pc,end=pc+4))


@pytest.mark.skipif(not shutil.which('gcc') or not shutil.which('objdump'), reason='GCC/binutils unavailable')
@pytest.mark.parametrize('body', [
    '4883ec1864488b042528000000488944240831c048893c24488b04244889c14801f1f0480fb10c2475f248c7c700000000488b0c2448890a488b54240864483314252800000075054883c418c3',
    '4883ec1864488b042528000000488944240831c0897c2404877424048b442404488b4c24086448330c252800000048890275084863c64883c418c3',
    '4883ec1864488b042528000000488944240831c0897c24048b4424044863c04889c101f14863c9f00fb14c240475ed48c7c7000000008b4c240448890a488b54240864483314252800000075054883c418c3',
])
def test_linked_rmw_target(tmp_path, body):
    """Relink observed x86 XCHG/CAS bodies with different PLT distances."""
    from riscv2x86_py.l3_local_region import target
    raw = bytes.fromhex(body)
    seq = b'\x0f\xb1' in raw
    width = 64 if b'\xf0\x48\x0f\xb1' in raw else 32
    model = dict(operation=dict(width_bits=width, rmw_operation='fetch_add' if seq else 'exchange'),
                 sequence=seq, roles=[0,1,2])
    assembly = """
    .text
    .globl main
    main:
        xor %eax,%eax
        ret
    .space PAD,0x90
    .globl checked
    .type checked,@function
    checked:
        .byte BODY
        call __stack_chk_fail@PLT
    .size checked,.-checked
    .section .note.GNU-stack,"",@progbits
    """.replace('BODY', ','.join(map(str,raw)))
    for exe, pad, flag in [('original',0,'-pie'), ('marked',32,'-no-pie')]:
        (tmp_path/'input.s').write_text(assembly.replace('PAD',str(pad)))
        obs.run(['gcc',flag,'input.s','-o',exe],tmp_path,exe+'-build')
    original, linked = [obs.Elf(tmp_path/p) for p in ('original','marked')]
    rows = obs.instructions(linked, 'checked', obs.run(
        ['objdump','-w','-d','marked'],tmp_path,'listing').stdout)
    start, end, *_ = target(rows,model)
    region = dict(start=rows[start][0], end=rows[end+1][0])
    assert original.code('checked') != linked.code('checked')
    assert obs._function_matches(original,linked,'checked',region)
