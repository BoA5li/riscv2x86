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
