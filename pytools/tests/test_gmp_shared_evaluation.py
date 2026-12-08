import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    import evaluate_gmp_shared as shared


class GmpSharedEvaluationTests(TestCase):
    def test_cases_require_exact_frozen_values_and_matching_entry(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            launcher = root / 'qemu'
            launcher.write_text('pinned')
            target = root / 'target.json'
            target.write_text(json.dumps({'entry': {'originalOutput': {'path': '/gmp/tests/mpz/t-powm'}}}))
            original = root / 'diagnostic-plan.json'
            case = {'caseId': 'seed42', 'arguments': ['10'], 'expectedExitCodes': [0],
                    'environmentOverrides': {'GMP_CHECK_RANDOMIZE': '42'}}
            stored = {'qemu': shared.d.snapshot(launcher), 'runtimePrefix': '/sysroot',
                      'timeoutSeconds': 600, 'cases': [case]}
            original.write_text(json.dumps({'basePlan': {**stored, 'targetPlan': shared.d.snapshot(target)}}))
            profile = root / 'cases.json'
            profile.write_text(json.dumps([{**stored, 'configurationPath': str(original)}]))
            _, cases, refs = shared.cases_from(profile, 't-powm')
            self.assertEqual(cases, [case])
            self.assertEqual([row['path'] for row in refs], [str(original), str(target)])
            with self.assertRaisesRegex(ValueError, 'HISTORICAL_CASE_PROFILE_MISMATCH'):
                shared.cases_from(profile, 't-div')
            profile.write_text(json.dumps([{**stored, 'configurationPath': str(original), 'timeoutSeconds': 10}]))
            with self.assertRaisesRegex(ValueError, 'HISTORICAL_CASE_PROFILE_MISMATCH'):
                shared.cases_from(profile, 't-powm')

    def test_candidate_projection_never_assigns_other_attempts_or_invents_l3(self):
        key = {'occurrenceIdentity': 'candidate', 'contextIdentity': 'context',
               'fragmentId': 'frag', 'route': 'shared', 'translationOutcome': 'emitted'}
        result = {'facts': {'attempts': [
            {'fragmentId': 'frag', 'attemptArtifactId': 'a1', 'status': 'verified',
             'layers': [{'level': 'L0', 'status': 'verified'}]},
            {'fragmentId': 'different', 'attemptArtifactId': 'a2', 'status': 'verified', 'layers': []},
        ]}}
        scope = {'fragmentId': 'frag', 'status': 'inconclusive', 'reasonCodes': ['no-intent']}
        output, = shared.results_for({'instances': [key]}, result, {'fragmentDecisions': [scope]})
        self.assertEqual([a['attemptArtifactId'] for a in output['formalAttempts']], ['a1'])
        self.assertEqual(output['l3Routing'], scope)
        self.assertEqual([l['level'] for l in output['formalAttempts'][0]['layers']], ['L0'])
