"""Discovery, compiler scope, replay and negative controls for single-region routes."""
import json
import shutil
import subprocess
import pytest
from riscv2x86_py import l3_local_dispatch as d
from riscv2x86_py import l3_discovery, l3_trace_deployment as deployment
from riscv2x86_py.l3_trace_support import Elf, digest


@pytest.mark.parametrize('kind,condition',[('branch','equal'),('jump','')])
def test_control_uses_real_proof_and_samples(tmp_path,kind,condition):
    from tests.test_l3_control_spec import fixture
    f,fn = fixture(tmp_path,kind,condition)
    ob = l3_discovery.analyze(f,[fn])
    assert d.region_candidate(f,[fn],None,None,ob)=='control'
    assert [p['propertyId'] for p in ob['requiredProperties']]==[d.TRANSFER[0]]
    with pytest.raises(ValueError):
        d.region_candidate(f,[],None,None,ob)


def test_memory_rechecks_static_object_and_scope(monkeypatch):
    from tests.test_l3_memory_trace import finding
    from riscv2x86_py import l3_mechanism_selection as ms
    monkeypatch.setattr(ms,'plan',lambda *args: ({},'memory'))
    calls = []
    monkeypatch.setattr(deployment,'function_scope',lambda s,r,f:calls.append(f))
    ob = dict(requiredProperties=[dict(propertyId=d.ACCESS[0],dimension=d.ACCESS[1],unit='fragment')])
    f = finding()
    assert d.region_candidate(f,[],None,None,ob)=='memory'
    assert calls==[f]
    f['approvalArtifact']['l2MemoryProofFacts']['nonAtomic']=False
    with pytest.raises(ValueError,match='NONATOMIC'):
        d.region_candidate(f,[],None,None,ob)
    assert len(calls)==1


def test_control_additional_absence_is_scoped():
    members = {'l':('eligible',[d.TRANSFER])}
    assert d.configured_members(members,{'l':'control'})=={'l':('eligible',[d.TRANSFER,d.ACCESS])}
    assert d.configured_members(members,{'l':'projection'})==members
    assert members['l'][1]==[d.TRANSFER]
    with pytest.raises(ValueError):
        d.configured_members({'l':('eligible',[d.ACCESS])},{'l':'control'})
    with pytest.raises(ValueError):
        d.profile(['projection','memory'])
    assert d.profile(['control'])=='control'


@pytest.mark.parametrize('kind',['control','memory'])
def test_audited_route_requires_exact_backend_and_member(kind,tmp_path,monkeypatch):
    from riscv2x86_py import l3_production_acceptance as acceptance
    backend = tmp_path/'backend.json'
    backend.write_text('{}')
    pin = digest(backend)
    contract = tmp_path/'contract'
    contract.write_text(json.dumps(dict(backendPath=str(backend),backendDigest=pin)))
    detail = dict(contractPath=str(contract),contractDigest=digest(contract),
                  fragmentResult=dict(resultIdentity='id'))
    detail['controlDeployment' if kind=='control' else 'traceDeployment'] = {}
    if kind=='memory':
        detail = dict(providerDetail=json.dumps(detail))
    layer = dict(level='L3',detail=json.dumps(detail))
    result = dict(attempts=[dict(fragmentId='f',validation=dict(layers=[layer]))],
                  translationEvaluationLink=dict(l3Requirements=dict(manifestIdentity='m')))
    fragment = dict(fragmentId='f',resultIdentity='id')
    monkeypatch.setattr(acceptance,'audit_evaluation',lambda r:dict(status='verified',
        fragments=[fragment],requirementManifestIdentity='m'))
    assert d.region_evidence(result,kind,backend,pin)=='f'
    with pytest.raises(ValueError,match='route mismatch'):
        d.region_evidence(result,'control' if kind=='memory' else 'memory',backend,pin)
    fragment['fragmentId']='other'
    with pytest.raises(ValueError,match='replay mismatch'):
        d.region_evidence(result,kind,backend,pin)
    fragment['fragmentId']='f'
    backend.write_text('changed')
    with pytest.raises(ValueError,match='backend binding'):
        d.region_evidence(result,kind,backend,pin)


def test_native_observer_entry_preserves_subject(tmp_path):
    cc=shutil.which('gcc')
    if not cc:
        pytest.skip('native GCC unavailable')
    src=tmp_path/'program.c'
    src.write_text('unsigned long load(unsigned long *p){unsigned long r;'
                   '__asm__ volatile("movq (%1), %0":"=r"(r):"r"(p):"memory");return r;}'
                   'int main(void){return 99;}')
    original=tmp_path/'original'
    subprocess.run([cc,'-O0','-fPIC',src,'-o',original],check=True)
    elf=Elf(original)
    with pytest.raises(ValueError):
        deployment.subject_flags(elf,'main')
    assembly=tmp_path/'subject.s'
    subprocess.run([cc,'-O0','-fPIC',*deployment.subject_flags(elf,'load'),'-S',src,'-o',assembly],check=True)
    assembly.write_text(deployment.label_assembly(assembly.read_text()))
    driver=tmp_path/'driver.c'
    driver.write_text('extern unsigned long load(unsigned long *);'
                      'int main(void){unsigned long x=42;return load(&x)!=42;}')
    observed=tmp_path/'observed'
    subprocess.run([cc,'-no-pie',driver,assembly,'-o',observed],check=True)
    assert Elf(observed).code('load')==elf.code('load')
    subprocess.run([observed],check=True)


@pytest.mark.parametrize('selected',[False,True])
def test_function_discovery_is_opt_in(tmp_path,monkeypatch,selected):
    from riscv2x86_py import automatic_batch_cli as auto
    src=tmp_path/'load.c'
    src.write_text('unsigned long load(const unsigned long *p){return *p;}')
    front=tmp_path/'front'
    front.touch(mode=0o755)
    monkeypatch.setattr(auto,'inspect_entry_points',lambda *a:(False,({'name':'load','arity':1,
        'returnType':'unsigned long','parameterTypes':['const unsigned long *']},)))
    inv=tmp_path/'inv'
    auto.prepare_automatic_inventory(src,inv,frontend=front,closed_program=True,
        selected_sources=frozenset([src]) if selected else None)
    request=d.read(inv/'cases/load/riscv2x86-evaluation.json')['request']
    assert ('--discover-l3' in request['translationCommand'])==selected


@pytest.mark.parametrize('fault',[False,True])
def test_two_routes_distinguish_demand_from_extra_checks(tmp_path,monkeypatch,fault):
    inp=tmp_path/'input'
    inp.mkdir()
    out=tmp_path/'out'
    catalog=tmp_path/'catalog'
    routes={'first':'memory','second':'control'}
    for key,kind in routes.items():
        (inp/(key+'.c')).write_text(key)
        folder=catalog/kind
        folder.mkdir(parents=True)
        (folder/'backend.json').write_text('{}')

    def fake_batch(args,folder,selected,selection=None):
        rows={}
        if selection:
            assert set(d.read(selection)['backends'])=={routes[p.stem] for p in selected}
        for src in selected:
            case=folder/'batch/cases'/src.stem
            case.mkdir(parents=True)
            (case/'evaluation-request.json').write_text(json.dumps(dict(
                sourceRoot=str(inp),sourceRelativePath=src.name)))
            rows[src.stem]=dict(caseId=src.stem)
        done=len(rows) if selection else 0
        n=len(rows)
        props={d.ACCESS[0]:1}
        if folder.name!='memory':
            props[d.TRANSFER[0]]=1
        counts=dict(eligibility=n,intentClassification=n,attempted=done,
                    completeExecution=done,architecturalIntentVerified=done,notRun=n-done,inconclusive=0)
        cov=dict(counts=counts,recognizedFragmentCount=n,eligibilityCounts={'eligible':n},
                 requiredPropertyCounts=props,uninvokedPropertyCounts={} if done else props,
                 providerInvocationCounts={'explicit':1} if folder.name=='memory' else {})
        return dict(batchIdentity='test',l3Coverage=cov),rows

    def fake_inspect(folder,row,source,executed,**kwargs):
        k=routes[source.stem]
        props=[d.TRANSFER] if k=='control' else [d.ACCESS]
        if executed:
            assert kwargs['region']==k and kwargs['backend']==catalog/k/'backend.json'
            if k=='control' and not fault:
                props.append(d.ACCESS)
        return {'line':('eligible',props)}, {'line':k}

    monkeypatch.setattr(d,'batch',fake_batch)
    monkeypatch.setattr(d,'inspect',fake_inspect)
    assert d.main(['--input',str(inp),'--output-directory',str(out),
                   '--closed-program','--frontend','unused','--backends',str(catalog)])==(3 if fault else 0)
    summary=d.read(out/'summary.json')
    assert summary['allPassed'] is not fault
    assert summary['verifiedProperties'][d.ACCESS[0]]==1
    assert summary['additionalChecks']==({} if fault else {d.ACCESS[0]:1})
    assert summary['cases']['second']['status']==('blocked' if fault else 'verified')
