import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    import batch_gmp_shared as batch


class GmpSharedBatchTests(TestCase):
    def test_resume_keeps_failure_and_counts_attempts_by_candidate(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)

            def save(name, value):
                path = root / name
                path.write_text(json.dumps(value))
                return path

            def task(cid, route):
                return {'contextIdentity': cid, 'instances': [
                    {'contextIdentity': cid, 'occurrenceIdentity': 'same-occurrence',
                     'route': route, 'instanceBindingIdentity': cid}]}

            tasks = [task('a', 'shared'), task('b', 'shared'), task('c', 'static')]
            roster = save('roster.json', batch.d.seal({
                'schemaVersion': batch.PLAN, 'contexts': tasks, 'readyCounts': {'shared': 2, 'static': 1},
            }, 'rosterIdentity'))
            profile = save('cases.json', [])
            translated = save('findings.json', {'findings': [{
                'physicalEditBinding': {'instanceBindingIdentity': t['contextIdentity']},
                'fragment': {'id': t['contextIdentity']}, 'translationOutcome': 'emitted',
            } for t in tasks]})
            original = save('original.json', {})
            records = [batch.context_result(t, batch.d.snapshot(translated), batch.d.snapshot(original), None)
                       for t in tasks]
            progress = save('progress.json', batch.d.seal({
                'schemaVersion': batch.RUN, 'roster': batch.d.snapshot(roster), 'contexts': records,
            }, 'translationBatchIdentity'))
            evaluation = save('evaluation.json', {})

            def formal(local, roster_ref, roster, progress_ref, record):
                if record['task']['contextIdentity'] == 'a':
                    raise ValueError('blocked context')
                local.output.mkdir()
                path = local.output / 'result.json'
                row = {'schemaVersion': batch.FORMAL, 'roster': roster_ref, 'caseProfile': batch.d.snapshot(profile),
                       'translationProgress': progress_ref, 'historicalCaseReferences': [],
                       'evaluation': batch.d.snapshot(evaluation), 'instances': [{
                           **record['instances'][0],
                           'formalAttempts': [
                               {'layers': [{'level': 'L1', 'status': 'verified'}],
                                'l1CanonicalInstructionCoverageVerified': False},
                               {'layers': [{'level': 'L1', 'status': 'failed'}]},
                           ],
                           'l3Routing': {'status': 'outside_scope'},
                       }]}
                path.write_text(json.dumps(batch.d.seal(row, 'sharedResultIdentity')))
                return path, row

            args = SimpleNamespace(roster=roster, translation_progress=progress, case_profile=profile,
                                   test_entry='t-powm', l3_registry=None, output=root / 'out',
                                   max_contexts=1, resume=False)
            with patch.object(batch, 'cases_from', return_value=({}, [], [])), \
                    patch.object(batch, 'evaluate_context', side_effect=formal) as evaluator:
                _, first = batch.batch(args)
                self.assertEqual(first['contextStatusCounts'],
                                 {'evaluation_blocked': 1, 'evaluation_not_scheduled': 1})
                args.resume = True
                _, final = batch.batch(args)
                _, again = batch.batch(args)

            self.assertEqual(evaluator.call_count, 2)
            self.assertEqual(final, again)
            self.assertEqual(final['candidateCount'], 2)
            self.assertEqual(final['formalLayerStatusCounts']['L1'], {'mixed': 1, 'not_run': 1})
            self.assertEqual(final['formalLayerStatusCounts']['L3'], {'not_applicable': 1, 'not_run': 1})
            self.assertEqual(final['l1CanonicalInstructionCoverageCounts'], {'not_verified': 1, 'not_run': 1})

    def test_missing_intent_is_not_marked_inapplicable(self):
        row = {'formalAttempts': [{'layers': [{'level': 'L0', 'status': 'verified'}]}],
               'l3Routing': {'status': 'inconclusive'}}
        self.assertEqual(batch.layer_status(row, 'L3'), 'applicability_inconclusive')
