from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    import diagnose_gmp_source_tests as diagnostics


class SourceTestDiagnostics(TestCase):
    def test_needs_exact_path_digest_and_order(self):
        def action(key, start, finish):
            return {'actionIdentity': key, 'observedInvocationInterval': {'start': start, 'finish': finish}}

        lib = {'resolvedPath': '/build/libgmp.so', 'digest': 'expected'}
        other_lib = {'resolvedPath': '/other/libgmp.so', 'digest': 'expected'}
        link = {'action': action('library', 1, 5), 'originalOutput': lib}
        good = action('good', 8, 10)
        too_early = action('early', 3, 4)
        observations = []
        for key, item, reason in (
            ('good', lib, None),
            ('early', lib, None),
            ('rejected', lib, 'test producer unavailable'),
            ('other-build', other_lib, None),
            ('changed', dict(lib, digest='changed'), None),
        ):
            observations.append({'actionIdentity': key, 'path': key, 'needed': ['libgmp.so.10'],
                                 'linkInputs': [item], 'blocker': reason})
        report = diagnostics.diagnose_libraries(
            {'library'}, [(link, 'libgmp.so.10')],
            {diagnostics.output_key(lib): [({'action': good}, ['test digest'])]},
            {'good': good, 'early': too_early}, observations)['library']
        self.assertEqual([row['status'] for row in report['entries']], [
            'verified_source_test_entry', 'exact_library_input_link_order_unconfirmed',
            'exact_library_input_test_evidence_rejected',
            'soname_dependency_without_exact_library_input', 'library_input_digest_differs',
        ])

    def test_reimports_stages_using_recorded_link_actions(self):
        build = {'captureConfig': 'capture.json', 'captureIdentity': 'id', 'stageSelection': 'build'}
        whole = {'captureIdentity': 'id', 'runRecords': [
            {'runId': 'a', 'stage': 'build', 'returnCode': 0},
            {'runId': 'b', 'stage': 'custom', 'returnCode': 0},
            {'runId': 'c', 'stage': 'no-new-actions', 'returnCode': 0},
        ], 'actions': [{'captureRunId': 'b', 'kind': 'link', 'observedReturnCode': 0,
                         'observedOutput': {'elfHeader': {'machine': 243, 'type': 3}}}]}
        stage = {'importComplete': True, 'selectedRunFailures': []}
        with TemporaryDirectory() as root, patch.object(diagnostics, 'inventory',
                side_effect=[whole, stage]) as reimport, patch.object(diagnostics, 'publish_checked') as publish:
            records, stages, runs = diagnostics.recorded_test_stages(build, Path(root))
        reimport.assert_called_with('capture.json', stage='custom')
        publish.assert_called_once_with(records[0], stage, diagnostics.checked_records)
        self.assertEqual(stages[0]['stage'], 'custom')
        self.assertEqual([row['stage'] for row in runs], ['custom', 'no-new-actions'])
