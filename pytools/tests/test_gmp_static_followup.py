from collections import defaultdict
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    from plan_gmp_static_followup import (
        DIRECT, QUALIFICATION, STAGED, VERIFIED, pending_contexts, replay_staging, test_plan as choose_tests,
    )

from riscv2x86_py.native_captured_deployment import seal, snapshot
from riscv2x86_py.project_compile_context import digest


class StaticFollowupTests(TestCase):
    def test_legacy_and_named_baselines_preserve_verified_coverage(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            row = {'contextIdentity': 'verified', 'occurrenceIdentities': ['1']}
            pending = {'contextIdentity': 'pending', 'occurrenceIdentities': ['2']}
            origins = {'reconciliationIdentity': 'origins', 'archiveInventoryIdentity': 'rv',
                       'contexts': [row, pending]}
            report = {'schemaVersion': QUALIFICATION, 'archiveOriginIdentity': 'origins',
                      'contexts': [dict(row, status=VERIFIED)]}
            for key, machine, archive in (('source', 243, 'rv'), ('target', 62, 'x86')):
                records = root / f'{key}.json'
                action = {'actionIdentity': key, 'kind': 'link', 'observedOutput': {
                    'path': f'/build/{key}/.libs/t-original', 'elfHeader': {'machine': machine},
                }}
                records.write_text(json.dumps({'schemaVersion': 'riscv2x86.project-build-records.v1',
                                               'actions': [action]}))
                report[key] = {'archiveInventoryIdentity': archive, 'testActionIdentity': key,
                               'inputs': [snapshot(records), snapshot(records)]}

            def reference(filename, value):
                path = root / filename
                path.write_text(json.dumps(seal(value, 'qualificationIdentity')))
                return snapshot(path)

            baseline = reference('legacy.json', report)
            named = reference('named.json', dict(report, testName='t-new'))
            coverage = {'archiveOriginIdentity': 'origins', 'occurrenceCount': 2,
                        'verifiedOccurrenceCount': 1, 'contexts': [
                            dict(row, verifiedQualifications=[baseline, named]),
                            dict(pending, verifiedQualifications=[]),
                        ]}
            with patch('plan_gmp_static_followup.checked_records',
                       side_effect=lambda file: json.loads(file.read_text())):
                self.assertEqual(pending_contexts(origins, coverage), ([pending], {'t-original', 't-new'}))
                path = root / 'target.json'
                capture = json.loads(path.read_text())
                capture['actions'][0]['observedOutput']['path'] = '/build/target/.libs/t-other'
                path.write_text(json.dumps(capture))
                report['target']['inputs'][1] = snapshot(path)
                coverage['contexts'][0]['verifiedQualifications'][0] = reference('legacy.json', report)
                with self.assertRaisesRegex(ValueError, 'PRIOR_TEST_NAME_MISMATCH'):
                    pending_contexts(origins, coverage)

    def test_ranks_direct_candidates_first_and_uses_both_build_makefiles(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for tree in ('source', 'rv', 'x86'):
                (root / tree / 'tests/mpz').mkdir(parents=True)
            for name, token in (('t-direct', 'mpz_gcd'), ('t-staged', 'mpz_mul'),
                                ('t-one-sided', 'mpz_tdiv')):
                (root / f'source/tests/mpz/{name}.c').write_text(f'void t(void) {{ {token}(); }}')
            (root / 'rv/tests/mpz/Makefile').write_text('tests = t-direct t-staged t-one-sided\n')
            (root / 'x86/tests/mpz/Makefile').write_text('tests = t-direct t-staged\n')
            entries = [
                ({'contextIdentity': 'a', 'status': DIRECT, 'occurrenceIdentities': ['1']}, {'headerOffset': 11}),
                ({'contextIdentity': 'b', 'status': STAGED, 'occurrenceIdentities': ['2', '3']},
                 {'headerOffset': 12}),
                ({'contextIdentity': 'c', 'status': DIRECT, 'occurrenceIdentities': ['4']}, {'headerOffset': 13}),
            ]
            tests, unmatched = choose_tests(
                root / 'source', [root / 'rv', root / 'x86'], set(), entries,
                {11: {'internal'}, 12: {'__gmpz_mul'}, 13: {'__gmpz_tdiv'}, 14: {'__gmpz_gcd'}},
                defaultdict(set, {11: {14}}))
            self.assertEqual([row['testName'] for row in tests], ['t-direct', 't-staged'])
            self.assertEqual(unmatched, ['c'])

    @skipUnless(shutil.which('ar'), 'GNU ar required')
    def test_isolated_staging_reproduces_archive_and_checks_exact_producer(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / 'build'
            build.mkdir()
            original = build / 'source.o'
            original.write_bytes(b'object contents\n')
            staged = build / 'lt1-source.o'
            staged.write_bytes(original.read_bytes())
            target = build / 'libgmp.a'
            ar = shutil.which('ar')
            subprocess.run([ar, 'qDc', str(target), str(staged)], check=True)
            log = root / 'build.log'
            log.write_text('libtool: link: ln source.o lt1-source.o || cp source.o lt1-source.o\n'
                           f'libtool: link: {ar} qDc {target} {staged}\n')
            config = root / 'capture.json'
            config.write_text(json.dumps({
                'tools': {'archive-wrapper': {'path': ar, 'digest': digest(ar)}},
                'archiveCapture': {'tools': {'archive-wrapper': {'profile': 'gnu-ar'}}},
            }))
            obj = snapshot(original)
            relation = dict(snapshot(staged), archiveActionIdentity='archive', archiveStartedMonotonicNs=9)
            action = {'kind': 'compile', 'actionIdentity': 'compile', 'observedOutput': obj,
                      'observedReturnCode': 0, 'exitStatusObserved': True,
                      'observedInvocationInterval': {'finish': 8}}
            archive_action = {
                'arguments': [ar, 'qDc', str(target), str(staged)], 'actionIdentity': 'archive',
                'archiveOperationEvidence': {
                    'before': {'arguments': ['qDc', str(target), str(staged)], 'inputs': [relation],
                               'profile': 'gnu-ar',
                               'archive': {}, 'plan': {'operation': 'append'}},
                    'after': {'archive': {'digest': digest(target)}},
                },
            }
            row = {'object': obj, 'archiveInput': relation, 'compileActionIdentity': 'compile',
                   'stagingLogEntries': [{'source': str(original), 'line': 1}],
                   'archiveAppendLogLines': [2], 'contextIdentity': 'staged', 'occurrenceIdentities': ['1']}
            chain = {'recordsPath': str(root / 'records.json'), 'archivePath': str(target),
                     'archiveDigest': digest(target), 'selection': {'operationIdentities': ['archive']}}
            records = {'captureConfig': str(config), 'actions': [action, archive_action]}
            origins = {'buildLog': snapshot(log)}
            replay = replay_staging([(row, {})], chain, records, origins, root / 'replay')
            self.assertTrue(replay['reproducedArchiveMatches'])
            self.assertFalse(replay['historicalOperationCaptureVerified'])
            self.assertEqual(replay['stagedObjects'][0]['historicalInputPath'], str(staged))
            wrong = dict(row, stagingLogEntries=[{'source': str(staged), 'line': 1}])
            with self.assertRaisesRegex(ValueError, 'STAGING_BINDING_MISMATCH'):
                replay_staging([(wrong, {})], chain, records, origins, root / 'wrong')
            archive_action['archiveOperationEvidence']['before']['profile'] = 'gnu-ranlib'
            with self.assertRaisesRegex(ValueError, 'ARCHIVER_CHANGED'):
                replay_staging([(row, {})], chain, records, origins, root / 'wrong-profile')
