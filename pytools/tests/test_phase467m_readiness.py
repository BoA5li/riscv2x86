import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'experiment'))
import phase467m_readiness as m
sys.path.pop(0)


def record(prop='memory'):
    return dict(stage='route_candidate', plan=dict(routes={'loc':'control'}),
                fragments={'loc':dict(eligibility='eligible',declared=[prop])})


class ReadinessTests(unittest.TestCase):
    def test_partition(self):
        old = {k:record() for k in 'abcde'}
        new = dict(old, a=record('control'))
        drift, groups = m.compare(old,new,{'a','b'},{'c'}, {'d':[{}]})
        self.assertEqual(set(drift), {'a'})
        self.assertEqual(groups, dict(review_change=['a'], receipt_review=['b'],
            bounded_reference_only=['c'],batch_review=['d'],unmatched=['e']))

    def test_bounded_drift_visible(self):
        drift, groups = m.compare({'x':record()},{'x':record('other')},set(),{'x'}, {})
        self.assertIn('x',drift)
        self.assertEqual(groups, {'bounded_reference_only':['x']})

    def test_membership(self):
        with self.assertRaises(ValueError):
            m.compare({'x':record()}, {}, set(), set(), {})
