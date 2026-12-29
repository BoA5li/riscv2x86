from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'experiment'))
try:
    import phase467j_fence_compare as compare
finally:
    sys.path.pop(0)


class FenceComparisonTests(unittest.TestCase):
    def test_closed_is_not_immutable(self):
        compare.check_route(['--closed-program'], True, False)
        with self.assertRaises(ValueError):
            compare.check_route(['--closed-program'], True, True)

    def test_driver(self):
        compare.check_route([], False, True)
        compare.check_route(['--closed-program','--immutable-driver'], True, True)
        with self.assertRaises(ValueError):
            compare.check_route(['--immutable-driver'], False, True)

    def test_conflict(self):
        with self.assertRaises(ValueError):
            compare.check_route(['--closed-program','--immutable-driver',
                                 '--instruction-stream-sync-registry'], True, True)

    def test_signature(self):
        fn = dict(name='renamed', returnType='U', parameterTypes=['U','U','U *'])
        probe = dict(function='renamed')
        self.assertIn('renamed(0, 1, &value)', compare.driver(probe, fn))
        for change in [dict(name='wrong'), dict(parameterTypes=['U','U','void *']),
                       dict(returnType='void')]:
            with self.assertRaises(ValueError):
                compare.driver(probe, dict(fn, **change))

    def test_no_synthetic_l3(self):
        row = compare.summarize(dict(status='verified', programValidationLevels={'L3':'not_run'}))
        self.assertEqual(row['levels']['L3'], 'not_run')
        self.assertIsNone(row['coverage'])
        self.assertEqual(row['boundedStreamRecords'], 0)
