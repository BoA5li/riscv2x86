"""Standalone and closed-program claims must remain disjoint."""
import json
import pytest
from .test_l3_fence_trace import fixture
from riscv2x86_py import l3_local_dispatch as d, l3_discovery
from riscv2x86_py import l3_production_acceptance as acceptance


def test_standalone_replays_compiler_and_proof(tmp_path):
    f, functions = fixture(tmp_path)
    ob = l3_discovery.analyze(f, functions)
    assert d.region_candidate(f, functions, None, None, ob) == 'fence'
    functions[0]['arity'] = 1
    with pytest.raises(ValueError):
        d.region_candidate(f, functions, None, None, ob)


@pytest.mark.parametrize('change', ['basis','visibility','environment','missing','projection','stale'])
def test_never_substitute_fence(tmp_path,change):
    f, functions = fixture(tmp_path)
    ob = l3_discovery.analyze(f, functions)
    sync = ob['synchronizationObligations']
    if change=='basis':
        sync['basisComplete']=False
    elif change=='missing':
        ob['requiredProperties'].pop()
    elif change=='projection':
        ob['logicalProjection']={}
    elif change=='stale':
        sync['basis']['relationKind']='other'
    else:
        sync['mechanismFamily']='instruction-visibility' if change=='visibility' else 'controlled-environment'
    with pytest.raises(ValueError):
        d.region_candidate(f,functions,None,None,ob)


def test_no_substitution_or_profile_split():
    data={'one':dict(status='discovered', routes={'a':'fence'}),
          'mixed':dict(status='discovered', routes={'a':'fence','b':'local-atomic'}),
          'done':dict(status='bounded_verified')}
    assert not d.schedule(data,{'memory','control','local-atomic'})
    assert 'missing backends' in data['one']['error']
    assert 'MIXED_BUILD' in data['mixed']['error']
    data['one']['status']='discovered'
    assert d.schedule(data,{'fence'})=={('fence',):['one']}


@pytest.mark.parametrize('scope',list(d.BOUNDED))
def test_bounded_does_not_grant_architectural_coverage(scope):
    members=[('eligible',[('bounded','execution_mechanism','program')]),('eligible',[d.ACCESS,d.SYNC])]
    pending={d.ACCESS[0]:1,d.SYNC[0]:1}
    counts=dict(intentClassification=2,eligibility=2,attempted=1,completeExecution=1,
                architecturalIntentVerified=0,notRun=1,inconclusive=0,**dict.fromkeys(d.BOUNDED.values(),0))
    counts[d.BOUNDED[scope]]=1
    c=dict(counts=counts,recognizedFragmentCount=2,eligibilityCounts={'eligible':2},
           requiredPropertyCounts=dict(pending,bounded=1),uninvokedPropertyCounts=pending,
           providerInvocationCounts={'automatic':1})
    token=[(scope,('bounded',))]
    d.coverage(c,members,False,bounded=token)
    counts['architecturalIntentVerified']=1
    with pytest.raises(ValueError,match='architecturalIntentVerified'):
        d.coverage(c,members,False,bounded=token)


def test_fence_replay_requires_scope_and_backend(monkeypatch,tmp_path):
    path=tmp_path/'contract.json'
    backend=tmp_path/'backend.json'
    backend.write_text('{}')
    pin=d.digest(backend)
    path.write_text(json.dumps(dict(backendPath=str(backend),backendDigest=pin)))
    detail=dict(contractPath=str(path),contractDigest=d.digest(path),fenceDeployment={},
                fragmentResult=dict(resultIdentity='r'))
    result=dict(attempts=[dict(fragmentId='f',validation=dict(layers=[dict(level='L3',detail=json.dumps(detail))]))],
                translationEvaluationLink=dict(l3Requirements=dict(manifestIdentity='m')))
    row=dict(fragmentId='f',resultIdentity='r',claimScope='architectural_intent',
             independentResultAuditComplete=True,productionAcceptanceComplete=True,physicalMicroarchitectureClaimed=False)
    monkeypatch.setattr(acceptance,'audit_evaluation',lambda r:dict(
        fragments=[row],status='verified',requirementManifestIdentity='m'))
    assert d.region_evidence(result,'fence',backend,pin)=='f'
    with pytest.raises(ValueError,match='backend binding'):
        d.region_evidence(result,'fence',backend,'wrong')
    row['claimScope']='bounded_closed_program_fence'
    with pytest.raises(ValueError,match='claim scope'):
        d.region_evidence(result,'fence',backend,pin)


def test_fence_driver_with_existing_main(tmp_path):
    import subprocess
    import shutil
    from types import SimpleNamespace
    from riscv2x86_py.l3_fence_deployment import build_side
    from riscv2x86_py.l3_fence_spec import samples, parse_samples
    from riscv2x86_py.l3_trace_support import Elf
    cc=shutil.which('gcc')
    if not cc:
        pytest.skip('native GCC unavailable')
    source=tmp_path/'program.c'
    source.write_text('void barrier(void){__asm__ volatile("mfence":::"memory");}'
                      'int main(void){return 99;}')
    ref=tmp_path/'ref'
    subprocess.run([cc,'-O0','-fPIC',source,'-o',ref],check=True)
    artifact=SimpleNamespace(artifact_path=str(ref),artifact_digest=d.digest(ref),
                             artifact_id='t',build_identity='b')
    plan=samples(None)
    result=build_side(source,'target',plan,dict(name='barrier'),dict(targetCompiler=cc),
                      artifact,tmp_path/'deployed')
    binary=result['executionArtifact']['artifactPath']
    assert Elf(binary).code('barrier')==Elf(ref).code('barrier')
    token='b'*64
    out=subprocess.check_output([binary,token],text=True)
    assert len(parse_samples(out,token,plan))==3


@pytest.mark.parametrize('fault',['none','receipt','source','manifest'])
def test_closed_program_requires_fresh_audit(tmp_path,monkeypatch,fault):
    from types import SimpleNamespace
    from riscv2x86_py import closed_program_evidence as evidence
    source=tmp_path/'example.c'
    source.write_text('/* source */')
    fid=str(source)+':3:1'
    req=dict(fragmentId=fid,requirementIdentity='req',eligibilityStatus='eligible',
             requiredProperties=[dict(propertyId='ordinary-memory.executed-fence',
                                      dimension='execution_mechanism',unit='program')])
    case=tmp_path/'batch/cases/demo'
    (case/'work').mkdir(parents=True)
    (case/'evaluation-request.json').write_text(json.dumps(dict(
        translationCommand=['--closed-program'],sourceRoot=str(tmp_path),sourceRelativePath=source.name)))
    (case/'work/closed-build.json').write_text(json.dumps(dict(
        inputs={str(source):'changed' if fault=='source' else d.digest(source)})))
    (case/'evaluation-result.json').write_text(json.dumps(dict(
        validationPlan=dict(experimentContractId=evidence.CONTRACT),status='verified',
        translationEvaluationLink=dict(l3Requirements={}))))
    monkeypatch.setattr(d,'parse_l3_requirement_manifest',lambda _:SimpleNamespace(requirements=[req]))
    receipt=dict(status='verified',claimScope='bounded_closed_program_fence',fragmentId=fid,
                 requirementIdentity='wrong' if fault=='manifest' else 'req')
    monkeypatch.setattr(evidence,'audit',lambda result,work:receipt)
    counts=dict(intentClassification=1,eligibility=1,attempted=1,completeExecution=1,
                architecturalIntentVerified=0,notRun=0,inconclusive=0,boundedFenceIntentVerified=1,
                boundedImmutableStreamVerified=0)
    row=dict(caseId='demo',resultPath='cases/demo/evaluation-result.json',
             programValidationLevels=dict.fromkeys(['L0','L1','L2','L3'],'verified'),status='verified',
             l3BoundedFenceResults=[] if fault=='receipt' else [receipt],l3ImmutableStreamResults=[],
             l3Coverage=dict(counts=counts,recognizedFragmentCount=1,eligibilityCounts={'eligible':1},
                             requiredPropertyCounts={'ordinary-memory.executed-fence':1},
                             uninvokedPropertyCounts={},providerInvocationCounts={'automatic':1}))
    if fault=='none':
        assert d.bounded_result(tmp_path,row,source)[1][0]==receipt['claimScope']
    else:
        with pytest.raises(ValueError):
            d.bounded_result(tmp_path,row,source)


def test_mixed_dispatch_does_not_rerun_closed(tmp_path,monkeypatch):
    inp=tmp_path/'input'
    inp.mkdir()
    for key in ['bounded','standalone']:
        (inp/(key+'.c')).write_text(key)
    catalog=tmp_path/'catalog'
    (catalog/'fence').mkdir(parents=True)
    (catalog/'fence/backend.json').write_text('{}')
    out=tmp_path/'out'
    calls=[]
    def batch(args,folder,selected,selection=None):
        calls.append((folder.name,sorted(p.stem for p in selected)))
        rows={}
        for src in selected:
            case=folder/'batch/cases'/src.stem
            case.mkdir(parents=True)
            (case/'evaluation-request.json').write_text(json.dumps(dict(
                sourceRoot=str(inp),sourceRelativePath=src.name)))
            rows[src.stem]=dict(caseId=src.stem,l3BoundedFenceResults=[{}] if src.stem=='bounded' else [])
        n=len(rows)
        pending={d.ACCESS[0]:1,d.SYNC[0]:1}
        props=dict(pending)
        if not selection:
            props['ordinary-memory.executed-fence']=1
        counts=dict(intentClassification=n,eligibility=n,attempted=1,completeExecution=1,
                    architecturalIntentVerified=int(bool(selection)),notRun=n-1,inconclusive=0,
                    boundedFenceIntentVerified=n-1,boundedImmutableStreamVerified=0)
        cov=dict(counts=counts,recognizedFragmentCount=n,eligibilityCounts={'eligible':n},
                 requiredPropertyCounts=props,uninvokedPropertyCounts={} if selection else pending,
                 providerInvocationCounts={} if selection else {'automatic':1})
        return dict(batchIdentity='id',l3Coverage=cov),rows
    monkeypatch.setattr(d,'batch',batch)
    prop='ordinary-memory.executed-fence'
    monkeypatch.setattr(d,'bounded_result',lambda *a:(
        {'1':('eligible',[(prop,'execution_mechanism','program')])},('bounded_closed_program_fence',(prop,))))
    monkeypatch.setattr(d,'inspect',lambda *a,**kw:({'2':('eligible',[d.ACCESS,d.SYNC])},{'2':'fence'}))
    assert d.main(['--input',str(inp),'--output-directory',str(out),'--frontend','test',
                   '--backends',str(catalog),'--closed-program'])==0
    assert calls==[('discovery',['bounded','standalone']),('fence',['standalone'])]
    summary=d.read(out/'summary.json')
    assert summary['verifiedProperties']=={d.SYNC[0]:1}
    assert summary['additionalChecks']=={d.ACCESS[0]:1}
    assert summary['boundedScopes']=={'bounded_closed_program_fence':1}
