import json
from types import SimpleNamespace as NS
import pytest

from riscv2x86_py import l3_local_sync_evidence as sync, l3_sync_obligations as obligations
from riscv2x86_py.l3_trace_support import identity
from riscv2x86_py.l3_atomic_machine import atomic_instruction
from riscv2x86_py.local_rmw_probe import vectors, expected


def fixture(seq, order='acq_rel'):
    flags = [order in ('acquire','acq_rel'),False,False,order in ('release','acq_rel')]
    op = dict(width_bits=64,alignment_bytes=8,rmw_operation='fetch_add',
              result_semantics='old_value',success_ordering=order,atomicity_scope='system',
              memory_object_identity='declared-local:x')
    widths=dict(inputCarrierWidth=64)
    basis=dict(operation=dict(op),widthRoles=widths)
    if seq:
        basis.update(lrscFactsIdentity=identity('lrsc'),sourceMechanism='lrsc-sequence')
    else:
        basis.update(atomicFactsIdentity=identity('atomic'))
    required=sorted(obligations.FAMILY_REQUIRED['atomic-rmw'])
    ob=dict(schemaVersion=obligations.SCHEMA,fragmentId='f',proofIdentity=identity('proof'),
            authorityIdentity=identity('authority'),effectRelationIdentity=identity('relation'),
            sourceProfileIdentity=identity('profile'),mechanismFamily='atomic-rmw',
            basis=basis,basisComplete=True,reasonCodes=[],effectRoles={'e':'source-operation'},
            requiredSubproperties=[dict(propertyId=k,required=True,
                                    evidenceKinds=sorted(obligations.REQUIREMENTS[k])) for k in required],
            declaredLimitations=obligations.LIMITS,physicalMicroarchitectureClaimed=False)
    ob['obligationIdentity']=identity(ob)
    props=[dict(propertyId=p) for p in [sync.MEM,sync.SYNC]+([sync.CONTROL] if seq else [])]
    req=dict(requiredProperties=props,fragmentId='f',proofIdentity=ob['proofIdentity'],
             approvedTargetRelationIdentity=ob['effectRelationIdentity'])
    model=dict(operation=op,widthRoles=widths,authorityIdentity=ob['authorityIdentity'],
               obligations=dict(synchronizationObligations=ob,requiredProperties=props))
    if seq:
        model['sequence']=dict(lr_ordering_bits=flags[:2],sc_ordering_bits=flags[2:])
        source=dict(operation='fetch_add',memoryWidthBits=64,lrOrderingBits=dict(aq=flags[0],rl=False),
                    scOrderingBits=dict(aq=False,rl=flags[3]))
        target=dict(operation='fetch_add',width=64,mechanism='x86-locked-cas-loop')
    else:
        source=atomic_instruction((0x0030b12f | (flags[0]<<26) | (flags[3]<<25)).to_bytes(4,'little'),243)
        target=atomic_instruction(bytes.fromhex('f0480fc108'),62)
    lines=['%d %d %016x %016x' % (i,j,*expected(model,a,b))
           for i,(a,b) in enumerate(vectors(model)) for j in range(2)]
    reports={}
    for side,ins,base in [('source',source,4096),('target',target,8192)]:
        window=dict(side=side,atomicPC=8,pcs=[4,8,12],instruction=ins,retryPCs=[8] if seq else [])
        window['windowIdentity']=identity(window)
        rows=[dict(sample=k,localAddress=base,attempts=1) for k in range(len(lines))]
        reports[side]=dict(window=window,receipt=dict(rawTraceDigest=identity(side)),binaryDigest=identity(ins),
                           facts=dict(attempts=rows,shapes=dict(success=['write'],**({'failure':[]} if seq else {}))),
                           result=dict(completed=len(lines)),stdout='\n'.join(lines)+'\n')
    shell=dict(scope=sync.INTERFACE_SCOPE,status='verified',fragmentId='f',shellRelationIdentity=identity('shell'),
               checks=[dict(property='compiler_visibility',status='verified')])
    prior=(None,None,NS(detail=json.dumps(shell),evidence_identity=sync.interface_identity(shell)))
    return model,reports,req,prior,sync.INTERFACE_SCOPE


@pytest.mark.parametrize('seq',[False,True])
@pytest.mark.parametrize('order',['relaxed','acquire','release','acq_rel'])
def test_subproperties(seq,order):
    args=fixture(seq,order)
    cmp,reasons=sync.compare(*args)
    assert not reasons
    sub=cmp[sync.SYNC]['subpropertyResults']
    assert set(sub)==obligations.FAMILY_REQUIRED['atomic-rmw']
    assert len({v['evidenceIdentity'] for v in sub.values()})==4
    assert all(v['status']=='verified' and v['evidenceIdentity']==identity(v['evidence']) for v in sub.values())
    assert sub['sync.ordering-contract']['evidence']['requested']==order
    assert (sync.CONTROL in cmp)==seq


@pytest.mark.parametrize('fault',['bits','lock','order','outcome','shell','trace','alignment','sample',
                                  'atomicPC','authority','missing','retry','scope'])
def test_reject(fault):
    model,reports,req,prior,scope=fixture(fault in ('bits','retry'))
    ob=model['obligations']['synchronizationObligations']
    src=reports['source']
    w=src['window']
    if fault=='bits': w['instruction']['lrOrderingBits']['aq']=False
    if fault=='lock': reports['target']['window']['instruction']['mechanism']='x86-unlocked-xadd'
    if fault=='order': w['instruction']['ordering']='release'
    if fault=='outcome': src['stdout']=''
    if fault=='shell': prior[2].evidence_identity=identity('other')
    if fault=='trace': src['receipt']['rawTraceDigest']=''
    if fault=='alignment': src['facts']['attempts'][0]['localAddress']=1
    if fault=='sample': src['facts']['attempts'][0]['sample']=False
    if fault=='atomicPC': w['atomicPC']=99
    if fault=='authority': model['authorityIdentity']=identity('other')
    if fault=='missing': ob['requiredSubproperties'].pop()
    if fault=='retry': w['retryPCs']=[]
    if fault=='scope': scope='architectural'
    for report in reports.values():
        win=report['window']
        win.pop('windowIdentity')
        win['windowIdentity']=identity(win)
    ob.pop('obligationIdentity')
    ob['obligationIdentity']=identity(ob)
    with pytest.raises(ValueError):
        sync.compare(model,reports,req,prior,scope)


def test_outcome_disagreement_does_not_falsify_mechanism():
    args=fixture(True)
    args[1]['target']['stdout'] = args[1]['target']['stdout'].rstrip()
    cmp,reasons=sync.compare(*args)
    assert reasons and cmp[sync.SYNC]['status']=='failed'
    assert cmp[sync.CONTROL]['status']==cmp[sync.MEM]['status']=='verified'
    assert [k for k,v in cmp[sync.SYNC]['subpropertyResults'].items() if v['status']=='failed']==['sync.atomic-outcome']


@pytest.mark.parametrize('key', sorted(obligations.FAMILY_REQUIRED['atomic-rmw']))
@pytest.mark.parametrize('remove', [True, False])
def test_replay_rejects_missing_or_rehashed_subproperty(key, remove):
    args = fixture(True)
    previous = {'comparison': sync.compare(*args)[0]}
    sync.compare(*args, previous=previous)
    sub = previous['comparison'][sync.SYNC]['subpropertyResults']
    if remove:
        del sub[key]
    else:
        sub[key]['evidence'] = {}
        sub[key]['evidenceIdentity'] = identity({})
    with pytest.raises(ValueError, match='L3_LOCAL_SYNC_REPLAY'):
        sync.compare(*args, previous=previous)


@pytest.mark.parametrize('attempts', [[],[True],[0],[-1],[1.0]])
def test_retry_coverage_invalid(attempts):
    with pytest.raises(ValueError):
        sync.retry_coverage(attempts)


@pytest.mark.parametrize('side', ['source','target'])
def test_retry_coverage_replay(side):
    args=fixture(True)
    report=args[1][side]
    report['facts']['shapes']=dict(success=['read','write'],failure=['read','write'])
    report['facts']['attempts'][0]['attempts']=3
    comparison,reasons=sync.compare(*args)
    assert not reasons
    control=comparison[sync.CONTROL]
    assert control['coverageScope']=='observed-paths-only'
    for name,value in control['retryCoverage'].items():
        count=len(args[1][name]['facts']['attempts'])
        assert value==dict(sampleCount=count,firstAttemptSuccess=count-int(name==side),
                           retryEvents=2 if name==side else 0,maxAttempts=3 if name==side else 1,
                           retriedSamples=int(name==side),failurePathObserved=name==side)
    control['retryCoverage'][side]['failurePathObserved']=False
    with pytest.raises(ValueError,match='L3_LOCAL_SYNC_REPLAY'):
        sync.compare(*args,previous={'comparison':comparison})
