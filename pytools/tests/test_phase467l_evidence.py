from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiment'))
try:
    import phase467l_evidence as audit
finally:
    sys.path.pop(0)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.case = self.root/'cases/unit'
        self.case.mkdir(parents=True)
        self.src = self.root/'unit.c'
        self.src.write_bytes(b'source')
        self.programs = {'unit':(b'source',{})}
        self.rows = {'unit':dict(stage='route_candidate',fragments={'3:1':dict(
            eligibility='eligible',declared=['memory'])})}
        self.req = dict(eligibilityStatus='eligible',fragmentId=str(self.src)+':3:1',
                        requiredProperties=[dict(propertyId='memory')])
        audit.corpus.save(self.case/'evaluation-request.json',
                          dict(sourceRoot=str(self.root),sourceRelativePath=self.src.name))

    def make(self, **changes):
        result = dict(status='verified',translationEvaluationLink=dict(
            l3Requirements=dict(requirements=[self.req])))
        result['evaluationIdentity'] = audit.identity(result)
        audit.corpus.save(self.case/'evaluation-result.json',result)
        counts = dict(eligibility=1,attempted=1,completeExecution=1,architecturalIntentVerified=1)
        counts.update(changes)
        item = dict(caseId='unit',status='verified',resultPath='cases/unit/evaluation-result.json',
                    evaluationIdentity=result['evaluationIdentity'],l3Coverage=dict(counts=counts),
                    programValidationLevels=dict.fromkeys(('L0','L1','L2','L3'),'verified'))
        doc = dict(caseCount=1,cases=[item])
        doc['batchIdentity'] = audit.identity(doc)
        audit.corpus.save(self.root/'batch-evaluation.json',doc)

    def scan(self):
        return audit.scan([self.root,self.root],{'unit'},self.programs,self.rows)

    def test_unique(self):
        self.make()
        hits, issues, total = self.scan()
        self.assertEqual((len(hits['unit']),issues,total),(1,[],1))

    def test_different_source(self):
        self.make()
        self.src.write_bytes(b'drift')
        self.assertFalse(self.scan()[0])

    def test_digest(self):
        self.make()
        (self.case/'evaluation-result.json').write_text('{}')
        self.assertTrue(self.scan()[1])

    def test_partial_and_bounded(self):
        for changes in (dict(completeExecution=0),dict(architecturalIntentVerified=0),
                        dict(attempted=True)):
            self.make(**changes)
            self.assertFalse(self.scan()[0])

    def test_wrong_location_or_property(self):
        for k,v in [('fragmentId',str(self.src)+':2:4'),
                    ('requiredProperties',[dict(propertyId='other')])]:
            old=self.req[k]
            self.req[k]=v
            self.make()
            self.assertFalse(self.scan()[0])
            self.req[k]=old

    def test_queue_separates_scopes(self):
        records = {x:dict(stage='route_candidate') for x in 'abcd'}
        records['e']=dict(stage='prerequisite')
        groups = audit.queue(records,{'a'},{'e':{}},{'b':[1,2]})
        self.assertEqual(groups,dict(historical_receipt_review=['a'],bounded_only=['e'],
            matched_batch_review=['b'],no_matching_batch_found=['c','d']))
