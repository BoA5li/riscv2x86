from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    from reconcile_gmp_archive_members import log_evidence, attribute


class ArchiveMemberReconciliationTests(TestCase):
    def setUp(self):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.build = Path(root.name).resolve()
        self.src = 'mpn/perfpow.o'
        self.dst = '.libs/libgmp.lax/lt96-perfpow.o'
        self.archive = {'actionIdentity': 'ar',
                        'arguments': ['/usr/bin/ar', 'cq', '.libs/libgmp.a', self.dst, 'mpz/perfpow.o']}
        self.staging = f'libtool: link: ln {self.src} {self.dst} || cp {self.src} {self.dst}'
        self.append = 'libtool: link: /capture/bin/ar ' + ' '.join(self.archive['arguments'][1:])
        self.obj = {'resolvedPath': str(self.build / self.src)}
        self.compile = {'observedInvocationInterval': {'start': 4, 'finish': 8}}
        self.member = {'resolvedPath': str(self.build / self.dst), 'archiveActionIdentity': 'ar',
                       'archiveStartedMonotonicNs': 10}

    def classify(self, log):
        stage, appends = log_evidence(log, self.build, [self.archive])
        return attribute(self.obj, self.compile, [self.member], stage, appends)

    def test_exact_staging_line_before_matching_captured_append(self):
        result = self.classify('\n'.join((self.staging, self.append)))
        self.assertEqual(result['status'], 'libtool_staging_correlated')
        self.assertEqual(result['archiveAppendLogLines'], [2])

    def test_same_basename_conflict_or_wrong_order_cannot_correlate(self):
        wrong_origin = self.staging.replace(self.src, 'mpz/perfpow.o')
        altered_fallback = self.staging.replace('cp ' + self.src, 'cp mpz/perfpow.o')
        for log in ((wrong_origin, self.append), (altered_fallback, self.append),
                    (self.append, self.staging), (self.staging, wrong_origin, self.append),
                    (self.staging, self.append.replace('mpz/perfpow.o', 'mpn/alt.o'))):
            with self.subTest(log=log):
                self.assertEqual(self.classify('\n'.join(log))['status'], 'libtool_staging_evidence_incomplete')

    def test_duplicate_or_missing_digest_and_unordered_compile_still_block(self):
        for matches in ([], [self.member, self.member]):
            self.assertEqual(attribute(self.obj, self.compile, matches, {}, {})['status'],
                             'archive_member_digest_not_unique')
        self.compile['observedInvocationInterval']['finish'] = 11
        self.assertEqual(self.classify(self.staging + '\n' + self.append)['status'],
                         'compile_before_archive_unconfirmed')
        self.compile['observedInvocationInterval']['finish'] = 8
        self.member['resolvedPath'] = self.obj['resolvedPath']
        self.assertEqual(self.classify('')['status'], 'direct_archive_input_confirmed')
