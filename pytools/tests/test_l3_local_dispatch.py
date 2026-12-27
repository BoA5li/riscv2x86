import json
import pytest
from riscv2x86_py import l3_local_dispatch as d


def test_conflict_is_not_split():
    records = {'x':dict(status='discovered',routes={'a':'projection','b':'local-atomic'}),
               'y':dict(status='discovered',routes={'a':'local-lrsc','b':'local-atomic'}),
               'z':dict(status='discovered',routes={})}
    assert d.schedule(records,set(d.LOCAL)) == {('local-atomic','local-lrsc'):['y']}
    assert records['x']['status']=='blocked'
    assert 'MIXED_BUILD' in records['x']['error']
    assert records['z']['status']=='not_applicable'


@pytest.mark.parametrize('mode',['run','plan','missing','drift','error','change','aggregate','discovery_error','partial'])
def test_mixed_cli(tmp_path,monkeypatch,mode):
    from riscv2x86_py import automatic_batch_cli as cli
    import sys
    inp = tmp_path/'input'
    inp.mkdir()
    out = tmp_path/'out'
    back = tmp_path/'backends'
    kinds = {'blue':'projection','red':'local-atomic','green':'local-lrsc','plain':None}
    if mode=='partial':
        kinds['cyan']='projection'
    for key,kind in kinds.items():
        (inp/(key+'.c')).write_text(key)
        if kind and not (mode=='missing' and key=='red'):
            path = back/d.LOCAL[kind]/'backend.json'
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_text('{}')
    calls = []
    def fake_batch(args,folder,selected,selection=None):
        names = {p.stem for p in selected}
        if selection:
            assert {kinds[k] for k in names}==set(d.read(selection)['backends'])
            calls.append(names)
        else:
            assert names==kinds.keys()
        rows = {}
        for key in names:
            case = folder/'batch/cases'/key
            case.mkdir(parents=True)
            (case/'evaluation-request.json').write_text(json.dumps(dict(
                sourceRoot=str(inp),sourceRelativePath=key+'.c')))
            rows[key] = dict(caseId=key, l3Coverage={'requiredPropertyCounts':{'mem':1} if kinds[key] else {}})
        return dict(batchIdentity='id',l3Coverage={'folder':folder.name}),rows
    def inspect(folder,row,source,executed):
        key = source.stem
        if not kinds[key]:
            assert not executed
            return {'a':('not_applicable',[])},{}
        if executed and key=='blue':
            if mode in ('error','partial'):
                raise ValueError('bad replay')
            if mode=='change':
                source.write_text('changed')
        return {'a':('eligible',[('mem','d','u')])},{'a':
            'local-lrsc' if mode=='drift' and executed and key=='blue' else kinds[key]}
    monkeypatch.setattr(d,'batch',fake_batch)
    monkeypatch.setattr(d,'inspect',inspect)
    def coverage(c,members,executed):
        if (mode in ('aggregate','partial') and c['folder']=='projection' or
                mode=='discovery_error' and not executed):
            raise ValueError('group mismatch')
    monkeypatch.setattr(d,'coverage',coverage)
    monkeypatch.setattr(sys,'argv',['cli','auto-local','--closed-program','--input',str(inp),
        '--output-directory',str(out),'--frontend','frontend','--backends',str(back)]
        + (['--plan-only'] if mode=='plan' else []))
    assert cli.main()==(0 if mode in ('plan','run') else 3)
    report = d.read(out/'summary.json')
    assert report['allPassed']==(mode=='run')
    assert report['statusCounts']['not_applicable']==1
    if mode=='discovery_error':
        assert not calls and report['aggregateCoverage']['discovery']=='rejected'
        assert report['unverifiedDeclaredProperties']=={'mem':3}
    elif mode in ('aggregate','partial'):
        assert not report['allPassed'] and report['errors']
        assert report['aggregateCoverage']['projection']=='rejected'
        assert report['verifiedRoutes']['projection']==1
        assert report['statusCounts']['verified']==3
        if mode=='partial':
            assert report['cases']['cyan']['status']=='verified'
            assert report['cases']['blue']['status']=='blocked'
            assert report['unverifiedDeclaredProperties']=={'mem':1}
    elif mode=='plan':
        assert not calls and not report['verifiedRoutes']
    else:
        assert len(calls)==(2 if mode=='missing' else 3)
        assert report['verifiedProperties']=={'mem':3 if mode=='run' else 2}
        assert report['verifiedRoutes']['local-lrsc']==1


def test_missing_source_rejected_before_build(tmp_path):
    from riscv2x86_py.automatic_batch_cli import prepare_automatic_inventory
    src = tmp_path/'input'
    src.mkdir()
    (src/'present.c').touch()
    with pytest.raises(ValueError,match='SOURCE_SET_CHANGED'):
        prepare_automatic_inventory(src,tmp_path/'inv',frontend='unused',
            selected_sources=frozenset({src/'present.c',src/'missing.c'}))
    assert not (tmp_path/'inv').exists()


def test_unknown_demand_and_incomplete_backend_do_not_fall_back():
    records = {'a':dict(status='discovered',routes={'1':'other'}),
               'b':dict(status='discovered',routes={'2':'local-lrsc','3':'local-atomic'}),
               'c':dict(status='blocked',demand={'other':1})}
    assert not d.schedule(records,{'projection','local-atomic'})
    assert all(r['status']=='blocked' for r in records.values())
    assert records['c']['demand']=={'other':1}


@pytest.mark.parametrize('prop', ['control.fragment-events','memory.fragment-access',
                                  'synchronization.fragment-events','sync.fence-mechanism'])
def test_nonlocal_does_not_default_to_atomic(prop):
    ob = dict(requiredProperties=[dict(propertyId=prop)])
    with pytest.raises(ValueError,match='OUTSIDE_SCOPE'):
        d.local_kind(ob,{})
    ob['synchronizationObligations'] = dict(mechanismFamily='memory-fence',basisComplete=True)
    with pytest.raises(ValueError,match='OUTSIDE_SCOPE'):
        d.local_kind(ob,{})


@pytest.mark.parametrize('seq',[True,False])
def test_local_candidate_requires_complete_obligations(seq):
    props = ['memory.fragment-access','synchronization.fragment-events']
    if seq:
        props.append('control.fragment-events')
    approval = {'l2LrscProofFacts':{'factsIdentity':'test'}} if seq else {}
    sync = dict(mechanismFamily='atomic-rmw',basisComplete=True)
    ob = dict(requiredProperties=[dict(propertyId=p) for p in props],synchronizationObligations=sync)
    assert d.local_kind(ob,approval)==('local-lrsc' if seq else 'local-atomic')
    sync['basisComplete']=False
    with pytest.raises(ValueError,match='SYNC_BASIS'):
        d.local_kind(ob,approval)
    sync['basisComplete']=True
    ob['requiredProperties'].pop()
    with pytest.raises(ValueError,match='PROPERTY_MISMATCH'):
        d.local_kind(ob,approval)
