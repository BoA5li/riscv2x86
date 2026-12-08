from pathlib import Path
import sys
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    from qualify_gmp_static import match_context


class StaticQualificationTests(TestCase):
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
