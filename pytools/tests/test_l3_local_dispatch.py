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


@pytest.mark.parametrize('mode',['run','plan','missing','drift','error','change'])
def test_mixed_cli(tmp_path,monkeypatch,mode):
    from riscv2x86_py import automatic_batch_cli as cli
    import sys
    inp = tmp_path/'input'
    inp.mkdir()
    out = tmp_path/'out'
    back = tmp_path/'backends'
    kinds = {'blue':'projection','red':'local-atomic','green':'local-lrsc','plain':None}
    for key,kind in kinds.items():
        (inp/(key+'.c')).write_text(key)
        if kind and not (mode=='missing' and key=='red'):
            path = back/d.LOCAL[kind]/'backend.json'
            path.parent.mkdir(parents=True)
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
            rows[key] = dict(caseId=key)
        return dict(batchIdentity='id',l3Coverage={}),rows
    def inspect(folder,row,source,executed):
        key = source.stem
        if not kinds[key]:
            assert not executed
            return {'a':('not_applicable',[])},{}
        if executed and key=='blue':
            if mode=='error':
                raise ValueError('bad replay')
            if mode=='change':
                source.write_text('changed')
        return {'a':('eligible',[('mem','d','u')])},{'a':
            'local-lrsc' if mode=='drift' and executed and key=='blue' else kinds[key]}
    monkeypatch.setattr(d,'batch',fake_batch)
    monkeypatch.setattr(d,'inspect',inspect)
    monkeypatch.setattr(d,'coverage',lambda *args: None)
    monkeypatch.setattr(sys,'argv',['cli','auto-local','--closed-program','--input',str(inp),
        '--output-directory',str(out),'--frontend','frontend','--backends',str(back)]
        + (['--plan-only'] if mode=='plan' else []))
    assert cli.main()==(0 if mode in ('plan','run') else 3)
    report = d.read(out/'summary.json')
    assert report['allPassed']==(mode=='run')
    assert report['statusCounts']['not_applicable']==1
    if mode=='plan':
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
