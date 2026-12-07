from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

EXPERIMENT = Path(__file__).resolve().parents[2] / 'experiment'
with patch.object(sys, 'path', [str(EXPERIMENT), *sys.path]):
    spec = spec_from_file_location('reconcile_gmp_qualification', EXPERIMENT / 'reconcile_gmp_qualification.py')
    module = module_from_spec(spec)
    spec.loader.exec_module(module)


class ReconciliationTests(TestCase):
    def test_macro_lines_overloaded_locations_and_physical_edit_boundary(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            original = root / 'example.c'
            src = b'first(x);\nsame(x); same(y);\nmissing(x);\n'
            original.write_bytes(src)
            sha = module.native.bytes_identity

            def occurrence(name, start, text):
                return {'occurrenceIdentity': name, 'contextIdentity': 'context',
                        'translationUnit': str(original), 'enclosingFunction': {'name': 'fn'},
                        'locationEvidence': {'expansionTokenSlice': {
                            'file': str(original), 'fileDigest': sha(src),
                            'beginOffset': start, 'endOffset': start + len(text),
                            'sliceDigest': sha(text),
                        }}}

            rows = [occurrence('first', 0, b'first'),
                    occurrence('same-left', 10, b'same'),
                    occurrence('same-right', 19, b'same'),
                    occurrence('missing', 28, b'missing')]
            body = b'# 1 "example.c" 1\nasm(...);\nasm(...); asm(...);\n\n# 1 "<built-in>"\nasm(...);\n'

            def derived(start, name, owner):
                return {'physicalAstRange': [start, start + 8],
                        'physicalStatementRange': [start, start + 9],
                        'statementDigest': sha(body[start:start + 9]), 'functionAstPath': [owner],
                        'instanceBindingIdentity': name, 'typedOperandContractsComplete': True}

            offsets = [i for i in range(len(body)) if body[i:].startswith(b'asm')]
            candidates = [derived(p, str(i), 7) for i, p in enumerate(offsets)]
            functions = [{'astPath': [7], 'name': 'fn'}]
            actual = module.reconcile(rows, candidates, functions, body, root)
            self.assertEqual([row['mappingStatus'] for row in actual], [
                'unique_position_match', 'ambiguous_position_match', 'ambiguous_position_match',
                'no_position_match'])
            self.assertEqual(actual[0]['derivedStatement']['byteRange'], [offsets[0], offsets[0] + 9])
            self.assertEqual(actual[0]['derivedStatement']['scope'], 'frozen-preprocessed-translation-unit')
            self.assertFalse(any(row['originalMacroEditAuthorized'] for row in actual))
            self.assertTrue(all(row['translationEligibility'] == 'pending' for row in actual))
            original.write_bytes(src + b'\n')
            with self.assertRaisesRegex(ValueError, 'ORIGINAL_EXPANSION_BYTES_CHANGED'):
                module.reconcile(rows, candidates, functions, body, root)
