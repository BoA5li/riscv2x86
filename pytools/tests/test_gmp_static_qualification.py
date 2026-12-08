import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    from qualify_gmp_static import FOLLOWUP, coverage, deployment, match_context, staging_bindings


class StaticQualificationTests(TestCase):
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
