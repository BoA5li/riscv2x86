import subprocess
import pytest
from riscv2x86_py import l3_atomic_backend as backend
from riscv2x86_py.atomic_extrema import EXTREMA_RELATIONS, EXTREMA_ENCODINGS
from riscv2x86_py.l3_atomic_machine import atomic_instruction
from riscv2x86_py.l3_extrema_window import calibration_bytes, calibration_machine
from riscv2x86_py.l3_local_region import window
from riscv2x86_py.local_rmw_probe import expected


@pytest.mark.parametrize('op',EXTREMA_RELATIONS)
@pytest.mark.parametrize('w',[32,64])
def test_extrema(op,w):
    probe=dict(operation=dict(rmw_operation=op,width_bits=w))
    sign=1<<(w-1)
    for a in (0,1,sign-1,sign,2*sign-1):
        for b in (0,1,sign-1,sign,2*sign-1):
            key=lambda v:v if op.endswith('u') or v<sign else v-2*sign
            choose=min if 'min' in op else max
            old=a if a<sign else a-2*sign
            assert expected(probe,a,b)==(old%(1<<64),choose(a,b,key=key))
    for code,name in EXTREMA_ENCODINGS.items():
        if name==op:
            word=(code<<27)|(3<<25)|(11<<20)|(10<<15)|((2 if w==32 else 3)<<12)|(12<<7)|47
            ins=atomic_instruction(word.to_bytes(4,'little'),243)
            assert (ins['operation'],ins['width'],ins['ordering'])==(op,w,'acq_rel')


@pytest.mark.parametrize('case',[c for c in backend.CASES if c['side']=='target'
                                 and c['operation'] in EXTREMA_RELATIONS])
def test_cas_calibration(tmp_path, case):
    asm=tmp_path/'a.S'
    asm.write_text(backend.probe(case))
    exe=tmp_path/'run'
    subprocess.run(['gcc','-nostdlib','-static','-no-pie',asm,'-o',exe],check=True)
    subprocess.run([exe],check=True,timeout=5)
    elf=backend.Elf(exe)
    assert backend.instruction(elf,backend.region(elf),case)['operation']==case['operation']
    code=b''.join(calibration_bytes(case))
    with pytest.raises(ValueError):
        calibration_machine(code[:-1]+b'\0',0,case)


@pytest.mark.parametrize('op,code',[
    ('fetch_min','897c2404 8dbe00000080 8b442404 8d8800000080 39cf 89f1 0f43c8 f00fb14c2404 75eb 0500000080 480500000080 8b7c2404 c3'),
    ('fetch_minu','897c2404 8b442404 39c6 89c1 0f46ce f00fb14c2404 75f1 8b7c2404 c3')])
def test_loop(op,code):
    model=dict(roles=[0,1,2],operation=dict(width_bits=32,rmw_operation=op))
    def check(text):
        rows=[]
        pc=100
        for raw in text.split():
            rows.append((pc,bytes.fromhex(raw)))
            pc+=len(rows[-1][1])
        return window(rows,model,'target')
    assert check(code)['retryPCs']
    for bad in (code.replace('f00f','0f'),code.replace('75','74'),
                code.replace('0f43','0f42').replace('0f46','0f47'),
                code.replace('8b442404','8b442408')):
        with pytest.raises(ValueError):
            check(bad)


def test_extrema_retry_before_extension():
    from riscv2x86_py.l3_local_observation import observe
    raw='897c2404 8dbe00000080 8b442404 8d8800000080 39cf 89f1 0f43c8 f00fb14c2404 75eb 0500000080 480500000080 8b7c2404 c3'
    pc=100
    rows=[]
    for b in map(bytes.fromhex,raw.split()):
        rows.append((pc,b))
        pc+=len(b)
    model=dict(roles=[0,1,2],operation=dict(width_bits=32,alignment_bytes=4,rmw_operation='fetch_min'))
    plan=window(rows,model,'target')
    pcs=plan['pcs'][:3]+plan['retryPCs']+plan['pcs'][3:]
    events=[(0,'write'),(2,'read'),(7,'read'),(13,'write'),(len(pcs)-1,'read')]
    trace=dict(paths=[dict(pcs=pcs,exit=plan['region']['end'])],
               memory=[dict(pc=pcs[i],address=4096,size=4,access=k,sample=0) for i,k in events],
               memoryTimeline=[dict(step=i,memoryIndex=j) for j,(i,k) in enumerate(events)])
    shapes=dict(failure=['read'],success=['write'])
    assert observe(plan,model,trace,shapes,1)[0]['attempts']==2
    trace['memory'][2]['address']+=4
    with pytest.raises(ValueError):
        observe(plan,model,trace,shapes,1)
