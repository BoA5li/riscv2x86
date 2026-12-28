import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from riscv2x86_py import l3_local_dispatch as dispatch

spec = importlib.util.spec_from_file_location(
    'audit', Path(__file__).resolve().parents[2]/'experiment/phase467f4f_audit.py')
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)


def test_source():
    cases = a.corpus()
    rows = [r for _,rs in cases.values() for r in rs.values()]
    assert len(rows) == 603 and all(r['ops']==r['manifestOps'] for r in rows)
    assert all(not x.startswith('unknown:') for r in rows for x in r['flags'])
    assert cases['case_013'][1]['4:56']['hints'] == [a.CTRL]
    assert set(cases['case_175'][1]) == {'4:72','5:72'}
    assert sum(any(r['hints'] for r in rs.values()) for _,rs in cases.values()) == 277


@pytest.mark.parametrize('ops,expected', [
    (['lr.d.aq','sc.d.rl','bnez'], [a.CTRL,a.MEM,a.SYNC]),
    (['amoswap.w.aqrl'], [a.MEM,a.SYNC]), (['c.ld'], [a.MEM]),
    (['fence'], [a.SYNC]), (['add'], []), (['ecall'], [])])
def test_classify(ops, expected):
    assert a.classify(ops)[0] == expected


def test_unknown_and_goto():
    assert a.classify(['future'], True) == ([a.CTRL], ['unknown:future'])


def test_locations():
    rows = {'4:1':dict(hints=[a.MEM])}
    r = dict(fragmentId='/x:4:2', requiredProperties=[], eligibilityStatus='not_applicable')
    assert a.reconcile(rows, [r], '/x') == ['4:2']
    assert rows['4:1']['eligibility']=='missing'
    for reqs in ([r,r], [dict(r,fragmentId='/other:4:1')]):
        with pytest.raises(ValueError):
            a.reconcile(rows,reqs,'/x')


@pytest.mark.parametrize('mode', ['ok','missing','blocked','reject','changed','mixed','none'])
def test_route(tmp_path, mode):
    root = tmp_path/'input'
    root.mkdir()
    src = root/'x.c'
    src.write_bytes(b'x')
    locs = ['1:1','2:1'] if mode=='mixed' else ['1:1']
    rows = {k:dict(hints=[a.MEM]) for k in locs}
    reqs = [dict(fragmentId=f'{src}:{k}', requiredProperties=[dict(propertyId=a.MEM)],
                 eligibilityStatus='eligible') for k in locs]
    status = 'inconclusive' if mode=='blocked' else 'verified'
    item = dict(resultPath='cases/x/evaluation-result.json',status=status,
                programValidationLevels=dict(L0='verified',L1='verified',L2=status))
    d = Mock(LOCAL=dispatch.LOCAL, REGIONS=dispatch.REGIONS,schedule=dispatch.schedule)
    d.read.side_effect = [dict(sourceRoot=str(root),sourceRelativePath='x.c'),
                          dict(status=status,translationEvaluationLink=dict(l3Requirements={}))]
    d.parse_l3_requirement_manifest.return_value = SimpleNamespace(requirements=reqs)
    d.inspect.return_value = ({k:('eligible',[]) for k in locs},dict(zip(locs,['memory','control'])))
    if mode=='reject':
        d.inspect.side_effect = ValueError('no local proof')
    if mode=='none':
        reqs[0].update(eligibilityStatus='not_applicable',requiredProperties=[])
        d.inspect.return_value = ({'1:1':('not_applicable',[])},{})
    if mode=='ok':
        (tmp_path/'memory').mkdir()
        (tmp_path/'memory/backend.json').write_text('{}')
    rec = {}

    def run():
        a.audit(d,tmp_path/'discovery','x',item,b'y' if mode=='changed' else b'x',
                rows,tmp_path,rec)

    if mode=='changed':
        with pytest.raises(ValueError, match='source mismatch'):
            run()
        return
    run()
    if mode=='blocked':
        assert rec['firstUnverified']=='L2'
        d.inspect.assert_not_called()
    elif mode=='reject':
        assert rec['stage']=='inspection_blocked'
    elif mode=='mixed':
        assert rec['stage']=='profile_blocked'
    elif mode=='none':
        assert rec['stage']=='no_local_demand' and rows['1:1']['missingHints']==[a.MEM]
    else:
        assert rec['stage']=='route_candidate'
        assert rec['backendFiles']['memory']==('missing' if mode=='missing' else 'present_unvalidated')
