import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiment'))
import phase467p_campaign as p
sys.path.pop(0)


def rec(name, n=1):
    return dict(plan=dict(routes={str(i):name for i in range(n)}),
                fragments={str(i):dict(eligibility='eligible',declared=['prop']) for i in range(n)})


class CampaignTests(unittest.TestCase):
    def test_pilot_diversity(self):
        data = {str(i):rec('projection',1+i//8) for i in range(17)}
        blocks = p.groups(data,data)
        self.assertEqual(len(blocks[0]['keys']),4)
        self.assertEqual({len(data[k]['fragments']) for k in blocks[0]['keys']},{1,2,3})
        self.assertEqual(sum(b['pilot'] for b in blocks),1)

    def test_resume_order(self):
        data = {n+str(i):rec(n) for n in p.SIZES for i in range(13)}
        blocks = p.groups(data,data)
        self.assertEqual(blocks,p.groups(data,list(reversed(data))))
        self.assertEqual(sum(len(g['keys']) for g in blocks[:4]),20)
        self.assertFalse(any(g['pilot'] for g in blocks[4:]))

    def test_mixed_rejected(self):
        r = rec('projection',2)
        r['plan']['routes']['1']='control'
        with self.assertRaises(ValueError):
            p.route(r)

    def test_incomplete(self):
        with self.assertRaises(ValueError):
            p.validate_summary({'allPassed':False},[],{},None,'control')

    def test_isolate(self):
        groups = p.groups({k:rec(k) for k in p.SIZES},list(p.SIZES))
        def run(i,g):
            if i==1:
                raise p.Blocked({'blocked':g['keys']})
        done,failed,skip = p.run_selected(groups,'pilot',None,run)
        self.assertEqual(done,['control','local-atomic','local-lrsc'])
        self.assertEqual(failed[0]['index'],1)
        self.assertFalse(skip)

    def test_selection_keeps_original_indices(self):
        groups = p.groups({k:rec(k) for k in p.SIZES},list(p.SIZES))
        seen = []
        done,failed,skip = p.run_selected(groups,'pilot',['local-atomic','local-lrsc'],
                                          lambda i,g:seen.append(i))
        self.assertEqual(seen,[2,3])
        self.assertEqual(skip,['control','projection'])
        self.assertEqual(len(done),2)
        self.assertFalse(failed)

    def test_integrity_error_stops(self):
        def run(i,g):
            raise ValueError('disk')
        with self.assertRaises(ValueError):
            p.run_selected([dict(pilot=True)],'pilot',None,run)

    def test_legacy_pins(self):
        from unittest.mock import patch
        old = dict(head=p.BASE,frontend='a')
        new = dict(old,head='new')
        with patch.object(p.subprocess,'run'), patch.object(p.subprocess,'check_output') as diff:
            diff.return_value='experiment/phase467p_campaign.py'
            p.compatible_pins(old,new)
            with self.assertRaises(ValueError):
                p.compatible_pins(old,dict(new,frontend='b'))
            diff.return_value='pytools/riscv2x86_py/other.py'
            with self.assertRaises(ValueError):
                p.compatible_pins(old,new)

    def test_rejection(self):
        from unittest.mock import patch
        s = dict(planOnly=False,allPassed=False,cases={'x':dict(status='blocked',error='bad')},
                 statusCounts={'blocked':1},aggregateCoverage=dict(discovery='verified',projection='rejected'),
                 errors={'projection':'coverage'})
        with patch.object(p,'read',return_value=s):
            self.assertEqual(p.rejection(Path('.'),['x'],'projection')['blocked'],{'x':'bad'})
            s['aggregateCoverage']['discovery']='rejected'
            with self.assertRaises(ValueError):
                p.rejection(Path('.'),['x'],'projection')
