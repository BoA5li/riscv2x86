import pytest
from riscv2x86_py import l3_local_dispatch as d, l3_mechanism_selection as mechanisms


@pytest.mark.parametrize('fault', ['none','scope','entry','missing','duplicate','proof','props','context','projection','approval'])
def test_joint_candidate_only(tmp_path,monkeypatch,fault):
    source=tmp_path/'entry.c'
    functions=[dict(functionId='entry',compilerJointScope={} if fault=='scope' else {'sites':[1,2,3]})]
    reqs,findings,items=[],[],[]
    for i in range(3):
        fid=f'{source}:{i+1}:1'
        props=[] if i==1 else [dict(zip(('propertyId','dimension','unit'),d.ACCESS))]
        ob=dict(programId='p',fragmentId=fid,proofIdentity=str(i),approvedTargetRelationIdentity='r',
                requiredProperties=props)
        reqs.append(dict(ob,eligibilityStatus='eligible' if props else 'not_applicable'))
        if i==1:
            reqs[-1].update(intentKind='none',approvedTargetRelationIdentity='')
            ob['requiredProperties']=[dict(zip(('propertyId','dimension','unit'),d.ACCESS))]
        findings.append(dict(fragment=dict(id=fid,compilerFragmentAuthority=dict(
            functionIdentity='other' if i==1 and fault=='entry' else 'entry'))))
        items.append(dict(fragmentId=fid,mechanism='joint',obligations=ob,status='static_prerequisites_satisfied'))
    from riscv2x86_py import l3_discovery
    monkeypatch.setattr(l3_discovery,'_classify',lambda item: (items[1]['obligations'],[1] if fault=='context' else []))
    if fault=='missing': items.pop()
    if fault=='duplicate': items[1]=items[0]
    if fault=='proof': items[1]['obligations']['proofIdentity']='stale'
    if fault=='props': items[0]['obligations']['requiredProperties']=[]
    if fault=='projection': items[0]['obligations']['logicalProjection']={}
    def plan(fs,fn,kinds):
        assert fs==findings and functions==fn and kinds=={'joint'}
        return dict(complete=True,semanticApproval=fault=='approval',productionAcceptanceComplete=False,
                    programId='p',members=items,planIdentity='plan',jointSpecIdentity='spec'),'joint'
    monkeypatch.setattr(mechanisms,'plan',plan)
    if fault!='none':
        with pytest.raises(ValueError,match='L3_JOINT'):
            d.joint_candidate(source,findings,functions,reqs)
        return
    routes=d.joint_candidate(source,findings,functions,reqs)
    assert routes=={'1:1':'joint','3:1':'joint'}
    record=dict(status='discovered',routes=routes)
    assert not d.schedule({'x':record},{'joint'})
    assert record['status']=='blocked' and record['jointPlan']['memberCount']==3
    assert not record['jointPlan']['executionAttempted']
