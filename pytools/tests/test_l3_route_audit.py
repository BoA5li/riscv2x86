from pathlib import Path
import pytest


@pytest.fixture
def audit(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]/'experiment'))
    import phase458_routes
    return phase458_routes


@pytest.mark.parametrize('change',['none','source','foreign','location','duplicate','property','status','extra'])
def test_relocated_inputs(audit,tmp_path,change):
    from phase454_l3 import preserves_demand
    left,right=tmp_path/'old',tmp_path/'new'
    def row(root):
        path=root/'input'/'probe.c'
        path.parent.mkdir(parents=True)
        path.write_bytes(b'abc')
        return dict(fragmentId=str(path)+':1:2',eligibilityStatus='eligible',
                    requiredProperties=[dict(propertyId='control.fragment-events',dimension='control_flow',unit='fragment')])
    a,b=row(left),row(right)
    if change=='source': (right/'input'/'probe.c').write_bytes(b'abd')
    if change=='foreign': b['fragmentId']=a['fragmentId']
    if change=='location': b['fragmentId']+='0'
    if change=='property': b['requiredProperties']=[]
    if change=='status': b['eligibilityStatus']='not_applicable'
    if change=='extra': b['requiredProperties'].append(dict(propertyId='memory.fragment-access',dimension='access_pattern',unit='fragment'))
    def match():
        return preserves_demand(left,right,'probe',b'abc',[a],[b,b] if change=='duplicate' else [b])
    if change in ('source','duplicate','foreign'):
        with pytest.raises(ValueError):
            match()
    else:
        assert match()==(change in ('none','extra'))


@pytest.mark.parametrize('mode',['projection','no-sidecar','no-backend','ready','lost','refused'])
def test_route_scope(audit,monkeypatch,mode):
    from riscv2x86_py import l3_execution_plan as planner
    control=mode!='projection'
    prop=dict(propertyId='control.fragment-events' if control else 'memory.fragment-access',
              dimension='control_flow' if control else 'access_pattern',unit='fragment')
    ids=['a'] if control else ['a','b']
    request=dict(requestIdentity='id',candidates=[dict(compilerFunctions=[dict(compilerJointScope=True)],
        finding=dict(fragment=dict(id=i),approvalArtifact={} if mode=='no-sidecar' else dict(l2AuthoritySidecar={}),
                     l2SemanticProfile=dict(patternKind='jump' if control else 'memory_load'))) for i in ids])
    expected={i:dict(eligibilityStatus='eligible',requiredProperties=[prop]) for i in ids}
    def analyze(f,functions):
        return dict(fragmentId=f['fragment']['id'],programId='p',
                    requiredProperties=[prop,dict(propertyId='memory.fragment-access',dimension='access_pattern',unit='fragment')] if control else [prop],
                    logicalProjection=None if control else dict(domain='declared-array'))
    monkeypatch.setattr(planner,'analyze',analyze)
    monkeypatch.setattr(audit.discovery,'analyze',analyze)
    def producer(*args):
        assert mode in ('ready','lost','refused')
        return dict(requestIdentity='id',profiles=[dict(fragmentId='a',complete=mode!='refused',
                    requiredProperties=[] if mode=='lost' else [prop])])
    monkeypatch.setattr(audit.routes,'produce',producer)
    result=audit.inspect(request,expected,set() if mode=='no-backend' else audit.FAMILIES)
    assert result['executionClaimed'] is False
    assert result['intentReady']==(mode=='ready')
    if mode=='projection':
        assert result['blockers']==['L3_PLAN_LOGICAL_PROJECTION_OBSERVER_REQUIRED']


@pytest.mark.parametrize('change',['ok','missing','drift','foreign','duplicate'])
def test_batch_audit(audit,monkeypatch,tmp_path,change,capsys):
    import sys
    import json
    def write(path, obj):
        p=tmp_path/path
        p.parent.mkdir(exist_ok=True,parents=True)
        p.write_text(json.dumps(obj))
    write('audit.json',dict(defaultBatch='batch',errors=[],classificationGaps=[],requiresExecution=['probe']))
    write('batch/batch-evaluation.json',dict(batchIdentity='batch',caseCount=1,
          cases=[dict(caseId='probe',programValidationLevels=dict(L3='not_run'))]))
    write('input/probe.c',0)
    prop=dict(propertyId='control.fragment-events',dimension='control_flow',unit='fragment')
    row=dict(fragmentId='f',requiredProperties=[prop],eligibilityStatus='eligible')
    req=dict(sourceDigest=audit.digest(tmp_path/'input/probe.c'),candidates=[dict(finding=dict(fragment=dict(id='f')))])
    resp=dict(profiles=[dict(fragmentId='f',requiredProperties=[prop],complete=True)])
    data=dict(request=req,response={} if change=='drift' else resp)
    if change=='foreign': req['sourceDigest']='wrong'
    if change!='missing': write('batch/x.l3-intent-production.json',data)
    if change=='duplicate': write('batch/y.l3-intent-production.json',data)
    monkeypatch.setattr(sys,'argv',['audit',str(tmp_path)])
    monkeypatch.setattr(audit,'demands',lambda *args:[row])
    monkeypatch.setattr(audit.discovery,'produce',lambda r:resp)
    monkeypatch.setattr(audit,'inspect',lambda *args:dict(intentReady=False))
    if change=='ok':
        audit.main()
        summary=json.loads(capsys.readouterr().out.split('\n',1)[1])
        assert summary['blocked']==['probe'] and summary['executions']==0 and not summary['validatedSelection']
    else:
        with pytest.raises(ValueError):
            audit.main()
