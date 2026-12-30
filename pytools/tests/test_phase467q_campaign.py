from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiment'))
import phase467q_campaign as q
sys.path.pop(0)


def sample(name,n=1):
    return dict(stage='route_candidate',plan=dict(routes={str(i):name for i in range(n)}),
                fragments={str(i):dict(eligibility='eligible',declared=['x']) for i in range(n)})


class Campaign(unittest.TestCase):
    def test_full_partition(self):
        records={}
        for name,n in zip(('control','projection','local-atomic','local-lrsc'),(42,36,144,16)):
            for i in range(n):
                records[name+str(i)]=sample(name,2 if name=='projection' and i<9 else 1)
        records['outside']=dict(stage='prerequisite')
        reused=['local-atomic'+str(i) for i in range(8)]
        batches=q.schedule(records,reused)
        todo=[k for g in batches for k in g['keys']]
        self.assertEqual(len(todo),230)
        self.assertEqual(len(set(todo)),230)
        self.assertFalse(set(todo)&set(reused))
        self.assertNotIn('outside',todo)
        self.assertEqual(sum(q.inventory(records,todo)['fragments'].values()),239)
        self.assertEqual(len(batches),41)

    def test_unknown_reuse(self):
        with self.assertRaises(ValueError):
            q.schedule({'a':sample('control')},['b'])

    def test_duplicate_reuse(self):
        with self.assertRaises(ValueError):
            q.schedule({'a':sample('control')},['a','a'])

    def test_incomplete_projection(self):
        rec=sample('projection',3)
        del rec['plan']['routes']['1']
        with self.assertRaises(ValueError):
            q.inventory({'a':rec},['a'])

    def test_resume_deterministic(self):
        data={str(i):sample('control') for i in range(13)}
        self.assertEqual(q.schedule(data,[]),q.schedule(dict(reversed(list(data.items()))),[]))
