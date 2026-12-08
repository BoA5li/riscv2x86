import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    from qualify_gmp_static import (
        FOLLOWUP, archive_pairs, coverage, deployment, match_context, staging_bindings,
        target_compile_members, target_staging_evidence,
    )


class StaticQualificationTests(TestCase):
    @skipUnless(shutil.which('ar'), 'GNU ar required')
    def test_target_staging_reproduces_archive_and_uses_logged_producer(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            build = root / 'build'
            build.mkdir()
            obj, other, staged, archive = [
                build / name for name in ('source.o', 'same-bytes.o', 'lt1-source.o', 'libgmp.a')
            ]
            for path in (obj, other, staged):
                path.write_bytes(b'object bytes\n')
            ar = shutil.which('ar')
            argv = [ar, 'qDc', str(archive), str(staged)]
            subprocess.run(argv, check=True)
            archive_ref = deployment.snapshot(archive)
            obj_ref = deployment.snapshot(obj)
            stage_ref = deployment.snapshot(staged)
            relation = dict(stage_ref, archiveActionIdentity='append', archiveStartedMonotonicNs=10)
            cfg = root / 'capture.json'
            cfg.write_text(json.dumps({
                'tools': {'target-ar': {'path': ar, 'digest': deployment.snapshot(ar)['digest']}},
                'archiveCapture': {'tools': {'target-ar': {'profile': 'gnu-ar'}}},
            }))
            log = root / 'build.log'
            log.write_text('libtool: link: ln source.o lt1-source.o || cp source.o lt1-source.o\n'
                           f'libtool: link: {" ".join(argv)}\n')
            (root / 'run-status.json').write_text(json.dumps(deployment.seal({'stages': [{
                'stage': 'build', 'returnCode': 0, 'logPath': str(log),
                'command': ['capture', str(cfg), str(build)],
            }]}, 'stateIdentity')))
            compiled = {'kind': 'compile', 'actionIdentity': 'cc', 'arguments': ['cc'],
                        'observedOutput': dict(obj_ref, elfHeader={'machine': 62}),
                        'observedCompileInputs': {'sourceDigest': 'same-c'}, 'exitStatusObserved': True,
                        'observedReturnCode': 0, 'observedInvocationInterval': {'start': 7, 'finish': 9}}
            unrelated = dict(compiled, actionIdentity='other',
                             observedOutput=dict(deployment.snapshot(other), elfHeader={'machine': 62}))
            archive_action = {'kind': 'archive', 'actionIdentity': 'append', 'arguments': argv,
                              'archiveOperationEvidence': {
                'before': {'profile': 'gnu-ar', 'arguments': argv[1:], 'inputs': [stage_ref],
                           'archive': {}, 'plan': {'operation': 'append'}},
                'after': {'archive': {'digest': archive_ref['digest']}},
            }}
            records = {
                'captureConfig': str(cfg), 'stageSelection': 'build',
                'runRecords': [{'stage': 'build', 'returnCode': 0, 'directory': str(build)}],
                'actions': [compiled, unrelated, archive_action],
            }
            chain = {'recordsPath': str(root / 'records.json'), 'archivePath': str(archive),
                     'archiveDigest': archive_ref['digest'], 'inventoryIdentity': 'x86-archive',
                     'selection': {'operationIdentities': ['append'], 'members': [relation]}}
            pairs = archive_pairs(archive.read_bytes(), chain)
            self.assertEqual(target_compile_members(chain, records, pairs), [])
            with patch('qualify_gmp_static.checked_records', return_value=records):
                evidence = target_staging_evidence(chain, root / 'proof')
            member, producer = target_compile_members(chain, records, pairs, evidence)[0]
            self.assertEqual((member['name'], producer['actionIdentity']), ('lt1-source.o', 'cc'))
            origin = {'status': 'direct_archive_input_confirmed', 'archiveInput': obj_ref,
                      'compileActionIdentity': 'cc'}
            rv64_member = dict(member, headerOffset=0)
            verified = match_context(origin, [(rv64_member, compiled)], [(member, producer)],
                                     {0: {'fn'}}, {member['headerOffset']: {'fn'}})
            self.assertEqual(verified['status'], 'static_paired_link_evidence_verified')
            log.write_text(log.read_text().replace('ln source.o', 'ln same-bytes.o'))
            with self.assertRaisesRegex(ValueError, 'STAGING_REPLAY_ARCHIVE_MISMATCH'):
                target_compile_members(chain, records, pairs, evidence)

    def test_replayed_staging_requires_member_binding_and_paired_code_contribution(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('producer.o', 'lt1-producer.o', 'libgmp.a'):
                (root / name).write_bytes(b'member' if name.endswith('.o') else b'archive')
            obj = deployment.snapshot(root / 'producer.o')
            staged = deployment.snapshot(root / 'lt1-producer.o')
            archive = deployment.snapshot(root / 'libgmp.a')
            relation = dict(staged, path='/original/lt1-producer.o', resolvedPath='/original/lt1-producer.o',
                            archiveActionIdentity='append', archiveStartedMonotonicNs=10)
            row = {'status': 'libtool_staging_correlated', 'contextIdentity': 'ctx',
                   'occurrenceIdentities': ['candidate'], 'object': obj,
                   'archiveInput': relation, 'compileActionIdentity': 'cc'}
            compile_action = {'kind': 'compile', 'actionIdentity': 'cc', 'observedOutput': obj,
                              'observedCompileInputs': {'sourceDigest': 'source'}, 'arguments': ['cc'],
                              'observedInvocationInterval': {'finish': 9},
                              'exitStatusObserved': True, 'observedReturnCode': 0}
            append = {'actionIdentity': 'append', 'archiveOperationEvidence': {
                'after': {'archive': {'digest': archive['digest']}},
            }}
            chain = {'inventoryIdentity': 'rv', 'archiveDigest': archive['digest'],
                     'selection': {'operationIdentities': ['append']}}
            origins = {'reconciliationIdentity': 'origins', 'contexts': [row]}
            member = {'name': 'lt1-producer.o', 'digest': obj['digest'], 'headerOffset': 100}
            stage = {'contextIdentity': 'ctx', 'occurrenceIdentities': ['candidate'],
                     'archiveActionIdentity': 'append', 'compileActionIdentity': 'cc',
                     'historicalInputPath': relation['path'], 'object': obj, 'stagedObject': staged}
            replay = {'reproducedArchiveMatches': True, 'stagedObjects': [stage], 'steps': [{
                'archiveActionIdentity': 'append', 'returnCode': 0,
                'expectedDigest': archive['digest'], 'observedDigest': archive['digest'],
            }]}
            followup = root / 'followup.json'

            def binding():
                report = {'schemaVersion': FOLLOWUP, 'archiveOriginIdentity': 'origins',
                          'archiveInventoryIdentity': 'rv', 'stagingReplay': replay}
                followup.write_text(json.dumps(deployment.seal(report, 'followupIdentity')))
                evidence = {'followup': deployment.snapshot(followup), 'reproducedArchive': archive}
                return staging_bindings(origins, chain, [compile_action, append], [(member, relation)], evidence)

            staged_bindings = binding()
            target = dict(compile_action, actionIdentity='target')
            target_member = dict(member, headerOffset=200)
            targets = [(target_member, target)]
            result = match_context(row, [], targets, {100: {'fn'}}, {200: {'fn'}}, staged_bindings)
            self.assertEqual(result['sourceBindingMethod'], 'libtool_staging_archive_reproduced')
            self.assertEqual(result['status'], 'static_paired_link_evidence_verified')
            self.assertEqual(match_context(row, [], targets, {}, {200: {'fn'}}, staged_bindings)['status'],
                             'static_source_code_contribution_unconfirmed')
            stage['historicalInputPath'] = '/wrong-archive-input.o'
            with self.assertRaisesRegex(ValueError, 'STAGING_REPLAY_MEMBER_BINDING_MISMATCH'):
                binding()

    def test_tests_count_only_newly_verified_occurrences_and_keep_evidence(self):
        origins = {'reconciliationIdentity': 'origin', 'contexts': [
            {'contextIdentity': 'both', 'occurrenceIdentities': ['1', '2']},
            {'contextIdentity': 'new', 'occurrenceIdentities': ['3']},
            {'contextIdentity': 'pending', 'occurrenceIdentities': ['4']},
        ]}
        source = {'inventoryIdentity': 'rv64'}
        target = {'inventoryIdentity': 'x86'}

        def report(*verified):
            return {'archiveOriginIdentity': 'origin',
                    'source': {'archiveInventoryIdentity': 'rv64'},
                    'target': {'archiveInventoryIdentity': 'x86'},
                    'contexts': [dict(row, status='static_paired_link_evidence_verified'
                                      if row['contextIdentity'] in verified else 'pending')
                                 for row in origins['contexts']]}

        old = [({'path': 'old'}, report('both'))]
        new = [({'path': 'new'}, report('both', 'new'))]
        result = coverage(origins, source, target, old, new)
        self.assertEqual(result['verifiedOccurrenceCount'], 3)
        self.assertEqual(result['newlyVerifiedOccurrenceCount'], 1)
        self.assertEqual(len(result['contexts'][0]['verifiedQualifications']), 2)
        self.assertFalse(result['contexts'][2]['verifiedQualifications'])
        with self.assertRaisesRegex(ValueError, 'ROSTER_OR_ARCHIVES_MISMATCH'):
            coverage(origins, source, {'inventoryIdentity': 'another'}, old, new)

    def test_match_requires_direct_origin_bound_object_and_common_code_definition(self):
        obj = {'resolvedPath': '/source/a.o', 'digest': 'rv64'}
        source = {'actionIdentity': 'source', 'observedOutput': obj,
                  'observedCompileInputs': {'sourceDigest': 'same-c'},
                  'arguments': ['gcc', '-DOPERATION_a']}
        target = {'actionIdentity': 'target', 'observedCompileInputs': {'sourceDigest': 'same-c'},
                  'arguments': ['gcc', '-DOPERATION_a']}
        origins = {'status': 'direct_archive_input_confirmed', 'compileActionIdentity': 'source',
                   'archiveInput': obj}
        a = {'name': 'a.o', 'digest': 'rv64', 'headerOffset': 100}
        b = {'name': 'x.o', 'digest': 'x86', 'headerOffset': 200}

        def check(row=origins, targets=((b, target),), target_functions=None):
            return match_context(row, [(a, source)], targets, {100: {'fn'}},
                                 {200: {'fn'}} if target_functions is None else target_functions)['status']

        self.assertEqual(check(), 'static_paired_link_evidence_verified')
        self.assertEqual(check(dict(origins, status='libtool_staging_correlated')),
                         'staging_operation_capture_required')
        self.assertEqual(check(dict(origins, archiveInput=dict(obj, digest='wrong'))),
                         'static_source_origin_binding_differs')
        self.assertEqual(check(target_functions={200: {'other'}}), 'static_target_code_member_not_unique')
        wrong = dict(target, arguments=['gcc', '-DOPERATION_b'])
        self.assertEqual(check(targets=[(b, wrong)]), 'static_target_code_member_not_unique')
        self.assertEqual(check(targets=[(b, target), (b, dict(target, actionIdentity='duplicate'))]),
                         'static_target_code_member_not_unique')
