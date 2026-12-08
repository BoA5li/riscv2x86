import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    import prepare_gmp_evaluation as evaluation


class GmpEvaluationRosterTests(TestCase):
    def test_freeze_preserves_two_contexts_and_excludes_unqualified_static_context(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)

            def write(name, schema, key, data):
                path = root / name
                path.write_text(json.dumps(evaluation.d.seal({'schemaVersion': schema, **data}, key)))
                return path

            def row(name, status):
                return {'occurrenceIdentity': 'same-candidate', 'contextIdentity': name, 'status': status,
                        'checkedDerivedStatement': {'bindingIdentity': name + '-binding',
                                                    'typedOperandContractsComplete': True}}

            static_rows = [{'contextIdentity': cid, 'occurrenceIdentities': ['same-candidate']}
                           for cid in ('archive', 'unqualified')]
            bundle = root / 'bundle.json'
            bundle.write_text('{}')
            campaign = write('campaign.json', evaluation.CAMPAIGN, 'qualificationIdentity', {
                'contextCount': 3, 'occurrenceCount': 3, 'readyForOriginalTranslationTrialCount': 1,
                'contexts': [{'contextIdentity': uid, 'bindingBundle': evaluation.d.snapshot(bundle),
                              'pairedRouteCandidates': [{}] if uid == 'shared' else []}
                             for uid in ('shared', 'archive', 'unqualified')],
                'occurrences': [row('shared', evaluation.READY), row('archive', 'static-required'),
                                row('unqualified', 'static-required')],
            })
            origins = write('origins.json', evaluation.ORIGINS, 'reconciliationIdentity', {
                'qualificationIdentity': evaluation.d.read(campaign)['qualificationIdentity'],
                'archiveInventoryIdentity': 'archive-id', 'contexts': static_rows,
            })
            origin_id = evaluation.d.read(origins)['reconciliationIdentity']
            static = write('static.json', evaluation.STATIC, 'qualificationIdentity', {
                'archiveOriginIdentity': origin_id, 'source': {'archiveInventoryIdentity': 'archive-id'},
                'contexts': [{**static_rows[0], 'status': evaluation.VERIFIED}],
            })
            coverage = write('coverage.json', evaluation.BATCH, 'coverageIdentity', {
                'archiveOriginIdentity': origin_id, 'testsFailed': {}, 'occurrenceCount': 2,
                'verifiedOccurrenceCount': 1, 'contexts': [
                    {**static_rows[0], 'verifiedQualifications': [evaluation.d.snapshot(static)]},
                    {**static_rows[1], 'verifiedQualifications': []},
                ],
            })
            result = evaluation.freeze(campaign, origins, coverage, ('unqualified',))
            self.assertEqual(result['readyCounts'], {'shared': 1, 'static': 1})
            self.assertEqual(result['excluded'][0]['reason'], 'excluded_by_experiment_scope')
            self.assertEqual({evaluation.occurrence_key(task['instances'][0]) for task in result['contexts']},
                             {('same-candidate', 'shared'), ('same-candidate', 'archive')})
            with self.assertRaisesRegex(ValueError, 'EXCLUSION_IS_ALREADY_ADMITTED'):
                evaluation.freeze(campaign, origins, coverage, ('archive',))

    def test_context_outcomes_require_the_exact_physical_binding(self):
        task = {'instances': [{'instanceBindingIdentity': 'one'}, {'instanceBindingIdentity': 'two'}]}
        found = {'physicalEditBinding': {'instanceBindingIdentity': 'two'}, 'fragment': {'id': 'f'},
                 'translationOutcome': 'unsupported'}
        result = evaluation.instance_outcomes(task, {'findings': [found]})
        self.assertEqual([row['translationOutcome'] for row in result], ['not_observed', 'unsupported'])
        self.assertEqual(result[1]['fragmentId'], 'f')
        with self.assertRaisesRegex(ValueError, 'DUPLICATE_IDENTITY'):
            evaluation.instance_outcomes(task, {'findings': [found, found]})
