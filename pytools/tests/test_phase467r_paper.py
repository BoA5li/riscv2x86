import sys
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiment'))
import phase467r_paper as paper
sys.path.pop(0)


class Paper(unittest.TestCase):
    def setUp(self):
        self.records = {'a':dict(stage='route_candidate'), 'b':dict(stage='prerequisite')}
        self.queues = dict(unmatched=['a'], bounded_reference_only=['b'])
        self.plan = dict(groups=[dict(keys=['a'])],reuse=dict(keys=['c']),pins={},closedProgram=True)
        self.run = dict(accepted=['a'],replayed=['c'],pins={},pending=[],blockedGroups=[],
                        pausedForDisk=False,semanticApproval=False)

    def test_reference_separation(self):
        out = paper.partition(self.records,{'b'},self.queues)
        self.assertEqual(out['b'],'bounded_reference_only')

    def test_overlap(self):
        with self.assertRaises(ValueError):
            paper.partition(self.records,{'a','b'},self.queues)

    def test_wrong_queue(self):
        with self.assertRaises(ValueError):
            paper.partition(self.records,{'b'},dict(unmatched=['b'],bounded_reference_only=['a']))

    def test_duplicate_queue(self):
        with self.assertRaises(ValueError):
            paper.partition(self.records,{'b'},dict(self.queues,receipt_review=['a']))

    def test_acceptance(self):
        paper.reconcile(self.plan,self.run,self.run,{'a','c'})

    def test_duplicate_replay(self):
        self.run['accepted']=['c']
        with self.assertRaises(ValueError):
            paper.reconcile(self.plan,self.run,self.run,{'a','c'})

    def test_unfinished(self):
        self.run['pending']=['d']
        with self.assertRaises(ValueError):
            paper.reconcile(self.plan,self.run,self.run,{'a','c'})

    def test_audit_drift(self):
        with self.assertRaises(ValueError):
            paper.reconcile(self.plan,self.run,dict(self.run,pins={'x':1}),{'a','c'})

    def test_screen(self):
        row = dict(eligibility='not_applicable',ops=['add'],manifestOps=['add'],
                   flags=[],declared=[],hints=[],missingHints=[],extraDeclarations=[])
        self.assertEqual(paper.screen(row),[])
        for key in ('flags','declared','hints','missingHints','extraDeclarations','route','manifestOps'):
            self.assertTrue(paper.screen(dict(row,**{key:['x']})))
