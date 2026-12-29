import pytest
from riscv2x86_py.l3_local_observation import observe
from riscv2x86_py.l3_local_region import window, instructions

# Instruction sequences from finite compiled regions. Relocate every PC.
MATRIX=[
('source',32,'exchange','2ac2 5800 2f25b708 83664100'),
('target',32,'exchange','897c2404 87742404 8b442404'),
('source',32,'fetch_add','2ac2 3ae4 5400 2fa50610 3b07b500 2fa8e618 e31a08fe 83664100'),
('target',32,'fetch_add','897c2404 8b442404 4863c0 4889c1 01f1 4863c9 f00fb14c2404 75ed 48c7c700000000 8b4c2404'),
('source',64,'fetch_add','2ae0 3ae4 2f350114 3307b500 af36e11a f5fa 8266'),
('target',64,'fetch_add','48893c24 488b0424 4889c1 4801f1 f0480fb10c24 75f2 48c7c700000000 488b0c24')]


def fixture(index,change=''):
    side,w,op,code=MATRIX[index]
    p=dict(roles=[0,1,2],operation=dict(rmw_operation=op,width_bits=w,alignment_bytes=w//8,
            result_semantics='old_value',success_ordering='relaxed'))
    if op=='fetch_add':
        p['sequence']=dict(lr_ordering_bits=[w==64,False],sc_ordering_bits=[False,w==64],arithmetic_width_bits=w)
    if change=='order':p['sequence']['lr_ordering_bits']=[False,False]
    if change=='branch':code=code.replace('75ed','75ec')
    if change=='unlock':code=code.replace('f048','48')
    if change=='wrong-slot':code=code.replace('897c2404','897c2408')
    if change=='input':p['roles']=[1,0,2]
    if change=='alu':code=code.replace('01f1','29f1')
    pc=0x13020
    rows=[]
    for token in code.split()+(['8280'] if side=='source' else ['c3']):
        b=bytes.fromhex(token)
        rows.append((pc,b))
        pc+=len(b)
    return window(rows,p,side),p


@pytest.mark.parametrize('index,change',[(4,'order'),(3,'branch'),(5,'unlock'),(1,'wrong-slot'),
                                         (0,'input'),(3,'alu')])
def test_reject_machine(index,change):
    with pytest.raises(ValueError):
        fixture(index,change)


def sample(index):
    plan,p=fixture(index)
    seq=plan['retryPCs']
    begin=plan['pcs'].index(seq[0]) if seq else 0
    path=plan['pcs'][:begin]+seq+plan['pcs'][begin:]
    records=[]
    timeline=[]
    for j,pc in enumerate(path):
        addr=0x8000
        width=p['operation']['width_bits']//8
        if j==0:kind='write'
        elif j==len(path)-1:kind='read'
        elif pc==plan['atomicPC']:
            kind='write' if pc not in path[j+1:] else 'read'
        elif str(pc) in plan['otherStores']:
            diff,width=plan['otherStores'][str(pc)]
            addr+=diff
            kind='write'
        elif seq and pc==(seq[0] if plan['side']=='source' else path[1]):kind='read'
        else:continue
        timeline.append(dict(step=j,memoryIndex=len(records)))
        records.append(dict(pc=pc,address=addr,size=width,access=kind,sample=0))
    trace=dict(paths=[dict(pcs=path,exit=plan['region']['end'])],memory=records,memoryTimeline=timeline)
    return plan,p,trace,dict(success=['write'],failure=['read']),1


@pytest.mark.parametrize('index',range(len(MATRIX)))
def test_complete(index):
    assert observe(*sample(index))[0]['attempts']==(1 if index<2 else 2)


@pytest.mark.parametrize('change',['address','sample','size','access','pc','path','timeline','exit','missing'])
def test_event_refusal(change):
    args=sample(2)
    trace=args[2]
    if change=='path':trace['paths'][0]['pcs'].pop(2)
    elif change=='timeline':trace['memoryTimeline'][1]['step']=0
    elif change=='exit':trace['paths'][0]['exit']=0
    elif change=='missing':trace['memory'].pop()
    else:trace['memory'][-2][change]=77
    with pytest.raises(ValueError):
        observe(*args)


def test_native_exchange_elf(tmp_path):
    import subprocess
    from riscv2x86_py.l3_trace_support import Elf
    c=tmp_path/'a.c'
    c.write_text("""
__attribute__((noinline)) unsigned long f(unsigned long a,unsigned long b,unsigned long *out){
    unsigned int cell=a;
    int old=__atomic_exchange_n(&cell,(unsigned int)b,__ATOMIC_RELAXED);
    *out=cell;
    return old;
}
int main(void){unsigned long out; return f(0,1,&out)!=0 || out!=1;}
""")
    exe=tmp_path/'a'
    subprocess.run(['gcc','-O2','-no-pie',c,'-o',exe],check=True)
    subprocess.run([exe],check=True)
    elf=Elf(exe)
    listing=subprocess.check_output(['objdump','-w','-d',exe],text=True)
    rows=instructions(elf,'f',listing)
    plan=window(rows,fixture(1)[1],'target')
    assert plan['instruction']['mechanism']=='x86-memory-xchg'


@pytest.mark.parametrize('change',['','offset','width','order','base','extra'])
def test_projection(change):
    from riscv2x86_py.l3_projected_observation import check_events
    p=dict(domain='private-frame',objectIdentity='sha256:'+'1'*64,objectBytes=16,alignment=4,
           accesses=[dict(kind=k,widthBytes=4,offset=0,operand=i) for i,k in enumerate(['store','load'])])
    t=dict(paths=[dict(pcs=[1,3],exit=5)],memory=[dict(sample=0,pc=i*2+1,address=16,size=4,access=k)
                        for i,k in enumerate(['write','read'])])
    if change=='offset':t['memory'][1]['address']=20
    if change=='width':t['memory'][0]['size']=8
    if change=='order':t['memory'].reverse()
    if change=='extra':t['memory'].append(t['memory'][1])
    args=(p,t,dict(start=1,end=5),1)
    if change:
        with pytest.raises(ValueError):
            check_events(*args,bases=[20 if change=='base' else 16])
    else:
        assert not check_events(*args)['independentBaseCompared']
        assert check_events(*args,bases=[16])['independentBaseCompared']


def test_direct_callback_is_calibrated_not_synthetic():
    args=sample(0)
    args[2]['memory'][1]['access']='read'
    with pytest.raises(ValueError):
        observe(*args)
    args[3]['success']=['read']
    assert observe(*args)[0]['attempts']==1


def test_projected_array_requires_independent_base_for_absolute_offset():
    from riscv2x86_py.l3_projected_observation import check_events
    p=dict(domain='declared-array',objectIdentity='sha256:'+'1'*64,objectBytes=8,
           expressionIdentity='sha256:'+'2'*64,accesses=[dict(kind='load',offset=2,widthBytes=2,operand=1)])
    t=dict(paths=[dict(pcs=[4],exit=8)],memory=[dict(sample=0,pc=4,address=18,size=2,access='read')])
    args=(p,t,dict(start=4,end=8),1)
    assert not check_events(*args)['independentBaseCompared']
    assert check_events(*args,bases=[16])['independentBaseCompared']
    with pytest.raises(ValueError):
        check_events(*args,bases=[18])


@pytest.mark.parametrize('index',[3,5])
def test_retry_cannot_follow_success_epilogue(index):
    plan,p,trace,shapes,count=sample(index)
    trace['paths'][0]['pcs']=plan['pcs'][:-1]+plan['retryPCs']+plan['pcs'][-1:]
    with pytest.raises(ValueError,match='RETRY_PATH'):
        observe(plan,p,trace,shapes,count)
