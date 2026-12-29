from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

from riscv2x86_py.translation_preflight import identity, write_preflight_failure
from riscv2x86_py.l3_intent_requirements import parse_l3_requirement_manifest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'experiment'))
try:
    import phase467h_prerequisites as audit
finally:
    sys.path.pop(0)


class PrerequisiteTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.discovery = self.root/'discovery'
        batch = self.discovery/'batch'
        case = batch/'cases'/'example'
        case.mkdir(parents=True)
        source = self.root/'input/example.c'
        source.parent.mkdir()
        source.write_bytes(b'example')
        save = audit.prior.save
        save(case/'evaluation-request.json', dict(sourceRoot=str(source.parent),
             sourceRelativePath=source.name, translatedReport='report.json'))
        self.report = case/'work/report.json'
        failure = write_preflight_failure(self.report, source, ['translate'], stage='frontend',
            reason_code=audit.FRONTEND, exc=ValueError(str(source)+':7:3: error: invalid operand'))
        reasons = [audit.REJECTED, audit.FRONTEND]
        result = dict(status='failed', reasonCodes=reasons, commands=[
            dict(phase='translation', command=['translate'], returnCode=2, timedOut=False)],
            translationEvaluationLink=dict(preflightFailure=dict(failure,
                artifactPath=str(self.report)+'.preflight.json')))
        result['evaluationIdentity'] = identity(result)
        self.result = case/'evaluation-result.json'
        save(self.result, result)
        item = dict(caseId='example', status='failed', reasonCodes=reasons,
                    evaluationIdentity=result['evaluationIdentity'],
                    resultPath=str(self.result.relative_to(batch)))
        data = dict(caseCount=1, cases=[item])
        data['batchIdentity'] = identity(data)
        self.batch = batch/'batch-evaluation.json'
        save(self.batch, data)
        probes = {'1:2': dict(hints=[]), '3:4': dict(hints=[])}
        self.corpus = {'example': (source.read_bytes(), deepcopy(probes))}
        audit.prior.reconcile(probes, [], source)
        save(self.root/'cases.json', dict(example=dict(status='failed', reasons=reasons,
            levels={}, stage='prerequisite', firstUnverified='L0', fragments=probes, extraLocations=[])))
        save(self.root/'summary.json', dict(batchIdentity=data['batchIdentity'], programs=1,
            corpusSha256=audit.prior.PIN, probes=2, eligibility=dict(missing=2),
            stages=dict(prerequisite=1), firstUnverified=dict(L0=1)))

    def check(self):
        return audit.audit(self.root, self.discovery, deepcopy(self.corpus),
                           parse_l3_requirement_manifest)

    def test_overlap(self):
        summary, details = self.check()
        self.assertEqual(summary['prerequisite'], 1)
        self.assertEqual(summary['missingProbesByFirstLayerOrStage'], {'L0':2})
        self.assertEqual(list(summary['programGroups'].values()), [['example']])
        self.assertIn('<source>: error:', next(iter(summary['preflightDiagnostics'])))
        self.assertEqual(details['example']['preflight']['reasonCode'], audit.FRONTEND)

    def test_drift(self):
        for path, key in [(self.batch,'caseCount'), (self.result,'status'),
                          (Path(str(self.report)+'.preflight.json'),'detail'),
                          (self.root/'summary.json','probes')]:
            with self.subTest(key=key):
                original = audit.read(path)
                audit.prior.save(path, dict(original, **{key:'changed'}))
                with self.assertRaises(ValueError):
                    self.check()
                audit.prior.save(path, original)

    def test_missing_artifact(self):
        Path(str(self.report)+'.preflight.json').unlink()
        with self.assertRaisesRegex(ValueError, 'example preflight'):
            self.check()
