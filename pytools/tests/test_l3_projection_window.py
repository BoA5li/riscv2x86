import shutil
import subprocess
import pytest

from riscv2x86_py.l3_projection_window import compare, frame_window, plan, sp_delta
from riscv2x86_py.phase6f_renderer import render_scalar_frame, VirtualPrivateFrameRecipe


def frame(width=4, offset=0):
    return dict(domain='private-frame', objectIdentity='sha256:'+'a'*64, objectBytes=16,
                alignment=width, accesses=[dict(kind=k, offset=offset, widthBytes=width, operand=i)
                                          for i,k in enumerate(('store','load'))])


@pytest.mark.parametrize('value,expected', [(0x7179,-48),(0x7139,-64),(0x1141,-16),
                                            (0x6141,16),(0xfc010113,-64)])
def test_sp(value, expected):
    assert sp_delta(value.to_bytes(2 if value<65536 else 4,'little'))==expected


def test_ambiguous_or_wrong_slot():
    rows = [(0,b'\x89\x45\xe0'),(3,b'\x8b\x45\xe0'),(6,b'\x90')]
    assert frame_window(rows,-48,frame())==(0,6)
    for bad in (rows*2,rows[:1],rows[::-1]):
        with pytest.raises(ValueError):
            frame_window(bad,-48,frame())
    with pytest.raises(ValueError):
        frame_window(rows,-48,frame(4,4))


@pytest.mark.parametrize('fault',['none','shift','missing','duplicate','wrong_store','path','base'])
def test_anchor(fault):
    window=dict(start=3,end=5,anchorPC=1,anchorOffset=-16,objectOffset=-48,pcs=[1,2,3,4])
    events=[dict(sample=0, pc=pc, address=address, size=width, access=kind)
            for pc,address,width,kind in [(1,4080,8,'write'),(2,4000,8,'write'),
                                         (3,4048,4,'write'),(4,4048,4,'read')]]
    raw=dict(memory=events,paths=[dict(pcs=[1,2,3,4],exit=5)])
    if fault=='none':
        result,bases=compare(frame(),raw,window,1)
        assert bases==[4048] and result['independentBaseCompared'] and not result['claimsL3']
        return
    if fault=='shift':
        for item in events[-2:]:
            item['address']+=4
    if fault=='missing': events.pop(0)
    if fault=='duplicate': events.insert(0,events[0])
    if fault=='wrong_store': events[0]['access']='read'
    if fault=='path': raw['paths'][0]['pcs'].pop()
    if fault=='base': events[0]['address']+=16
    with pytest.raises(ValueError):
        compare(frame(),raw,window,1)


@pytest.mark.parametrize('width,off',[(4,0),(4,4),(8,8)])
def test_native_frame(tmp_path,width,off):
    pytest.importorskip('elftools')
    if not shutil.which('gcc') or not shutil.which('objdump'):
        pytest.skip('native GNU compiler and objdump required')
    body=render_scalar_frame(VirtualPrivateFrameRecipe.storage_identifier,16,width,off,width*8,True,'r','a')
    code=('unsigned long renamed(unsigned long a) {unsigned long r;'+body+
          'return r;} int main(void){return renamed(7)!=7;}')
    (tmp_path/'test.c').write_text(code)
    for target in ('plain','layout'):
        subprocess.run(['gcc','-O0','-fPIC','-fstack-protector-strong','-no-pie',
                        *(['-gdwarf-4'] if target=='layout' else []),
                        'test.c','-o',target],cwd=tmp_path,check=True)
    shutil.copy(tmp_path/'plain',tmp_path/'marked')
    subprocess.run([tmp_path/'marked'],check=True)
    w=plan(tmp_path,{'name':'renamed'},frame(width,off),'target')
    assert len([pc for pc in w['pcs'] if pc>=w['start']]) in (2,4) and w['anchorPC']<w['start']<w['end']


def test_declared_array_from_compiler(tmp_path):
    pytest.importorskip('elftools')
    if not shutil.which('gcc') or not shutil.which('objdump'):
        pytest.skip('native GNU compiler and objdump required')
    from riscv2x86_py.l3_control_deployment import label_assembly
    src = '''unsigned long read_second(unsigned long a, unsigned long b){
        unsigned short values[2]={a,b}; unsigned long out;
        __asm__("movzwq %1,%q0":"=r"(out):"m"(values[1]));
        return out;
    }'''
    (tmp_path/'unit.c').write_text(src)
    (tmp_path/'main.c').write_text('int main(void){return 0;}')
    def compile_unit(*args):
        subprocess.run(['gcc','-O0','-fPIC','-no-pie',*args],cwd=tmp_path,check=True)
    compile_unit('-S','unit.c','-o','plain.s')
    (tmp_path/'marked.s').write_text(label_assembly((tmp_path/'plain.s').read_text(),False))
    for variant in ('plain','marked'):
        compile_unit(variant+'.s','main.c','-o',variant)
    compile_unit('-gdwarf-4','unit.c','main.c','-o','layout')
    obj='sha256:'+'a'*64
    props=dict(domain='declared-array',objectBytes=4,objectIdentity=obj,
               expressionIdentity='sha256:'+'b'*64,
               accesses=[dict(kind='load',offset=2,widthBytes=2,operand=1)])
    fn=dict(name='read_second',l2OperandBoundary=dict(declarations={obj:dict(name='values')}))
    window=plan(tmp_path,fn,props,'target')
    assert window['start']==window['pcs'][-1]
    from riscv2x86_py.l3_projection_window import local_offset
    from riscv2x86_py.l3_trace_support import Elf
    binary=tmp_path/'layout'
    props['objectBytes']=8
    with pytest.raises(ValueError,match='DEBUG_SIZE'):
        local_offset(binary,fn['name'],Elf(binary).symbol(fn['name'])[0],props,fn)
