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
    assert not d.schedule({'x':record},set())
    assert record['status']=='blocked' and record['jointPlan']['memberCount']==3
    assert not record['jointPlan']['executionAttempted']

    record = dict(status='discovered', routes=routes)
    assert d.schedule({'x':record},{'joint'}) == {('joint',):['x']}
    assert record['status']=='planned' and record['profile']=='joint'
    members = d.inventory(source,reqs)
    assert d.configured_members(members,routes)['2:1']==('eligible',[d.ACCESS])
    assert members['2:1']==('not_applicable',[]) and '2:1' not in routes


@pytest.mark.parametrize('fault', ['none','split','backend','scalar','spec','audit','l2','context','report'])
def test_joint_capture_binding(tmp_path, monkeypatch, fault):
    import json
    from riscv2x86_py import l3_joint_route, l2_compiler_interface as interface
    source, report, backend, path = [tmp_path / name for name in ('x.c','report','backend','group')]
    backend.write_text('backend')
    ids = [str(source)+':'+loc for loc in ('1:1','2:1','3:1')]
    candidate = d.JointCandidate({'1:1':'joint','3:1':'joint'}, dict(memberCount=3,
        eligibleCount=2, contextFragments=[ids[0 if fault=='context' else 1]], jointSpecIdentity='spec'))
    members = [dict(fragmentId=f,kind=k) for f,k in zip(ids,['memory_load','scalar','memory_store'])]
    if fault=='scalar':
        members[1]['kind']='memory_load'
    spec = dict(specIdentity='other' if fault=='spec' else 'spec',members=members)
    group = dict(backendPath=str(backend),backendDigest=d.digest(backend),deployment=dict(
        inputs=dict(source=str(source),report=str(report)),spec=spec))
    path.write_text(json.dumps(group))
    def attempt(i):
        detail = dict(jointCapturePath=str(path),jointCaptureDigest=d.digest(path))
        if fault=='split' and i==1:
            detail['jointCapturePath'] += '.other'
        return dict(validation=dict(layers=[{}, {}, {}, dict(detail=json.dumps(detail))]))
    result = dict(translationEvaluationLink=dict(l2Requirements=dict(
        schemaVersion=interface.REQUIREMENTS,requirements=[])),attempts=[attempt(i) for i in range(3)])
    monkeypatch.setattr(interface,'audit_checks',lambda *a:dict(required=5,verified=5,
        invalid=int(fault=='l2'),requiredFragments=3,resultFragments=3))
    monkeypatch.setattr(l3_joint_route,'audit_result',lambda r:dict(status='verified',
        independentResultAuditComplete=True,productionAcceptanceComplete=fault!='audit',
        programExecutionUnitCount=1,captureGroupCount=1,fragments=members))
    def run():
        d.joint_evidence(result,report if fault!='report' else source,source,candidate,
                         backend,'changed' if fault=='backend' else d.digest(backend))
    if fault=='none':
        run()
    else:
        with pytest.raises(ValueError):
            run()


@pytest.mark.parametrize('mode',['run','plan','drift'])
def test_joint_dispatch_separates_scalar_negative(tmp_path,monkeypatch,mode):
    import json
    source = tmp_path/'entry.c'
    source.write_text('test')
    backend = tmp_path/'backends/joint/backend.json'
    backend.parent.mkdir(parents=True)
    backend.write_text('{}')
    out = tmp_path/'out'
    members = {'1:1':('eligible',[d.ACCESS]),'2:1':('not_applicable',[]),'3:1':('eligible',[d.ACCESS])}
    routes = d.JointCandidate({'1:1':'joint','3:1':'joint'},dict(
        contextFragments=[str(source)+':2:1'],memberCount=3,eligibleCount=2))
    calls = []
    def batch(args,folder,selected,selection=None):
        calls.append(folder.name)
        if selection:
            assert d.read(selection)['backends']=={'joint':str(backend)}
        case = folder/'batch/cases/entry'
        case.mkdir(parents=True)
        (case/'evaluation-request.json').write_text(json.dumps(dict(
            sourceRoot=str(tmp_path),sourceRelativePath=source.name)))
        return dict(batchIdentity='batch',l3Coverage={}),{'entry':dict(
            l3Coverage=dict(requiredPropertyCounts={d.ACCESS[0]:2}))}
    def inspect(folder,row,src,executed,**kw):
        if not executed:
            return members,routes
        assert kw['joint'] is routes and kw['pin']==d.digest(backend)
        configured = d.configured_members(members,routes)
        if mode=='drift':
            configured['2:1']=('eligible',[d.SYNC])
        return configured,dict.fromkeys(members,'joint')
    monkeypatch.setattr(d,'batch',batch)
    monkeypatch.setattr(d,'inspect',inspect)
    monkeypatch.setattr(d,'coverage',lambda *a,**kw:None)
    rc = d.main(['--input',str(source),'--output-directory',str(out),'--frontend','frontend',
                 '--backends',str(backend.parents[1]),'--closed-program']+
                (['--plan-only'] if mode=='plan' else []))
    summary = d.read(out/'summary.json')
    assert rc==(3 if mode=='drift' else 0)
    assert calls==(['discovery'] if mode=='plan' else ['discovery','joint'])
    assert summary['allPassed']==(mode=='run')
    assert summary['verifiedRoutes']==({'joint':2} if mode=='run' else {})
    assert summary['verifiedProperties']==({d.ACCESS[0]:2} if mode=='run' else {})
    assert summary['additionalChecks']==({d.ACCESS[0]:1} if mode=='run' else {})
