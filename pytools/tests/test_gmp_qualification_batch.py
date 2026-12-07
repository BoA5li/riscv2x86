import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from riscv2x86_py import project_instance_eligibility as eligibility
from riscv2x86_py import project_native_input as native_input
from riscv2x86_py import project_native_macro_preflight as preflight
from riscv2x86_py.project_build_records import identity
from riscv2x86_py.project_compile_context import digest


class QualificationBatchTests(TestCase):
    def test_one_check_for_frozen_batch_and_recheck_inputs_on_exit(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'evidence.json'
            path.write_text('{}')
            value = {'records': []}

            def validate(_):
                digest(path)

            with patch.object(eligibility, 'validate', side_effect=validate) as initial:
                with patch.object(preflight, 'validate_eligibility') as separate:
                    with self.assertRaisesRegex(ValueError, 'VERIFICATION_INPUT_CONTENT_CHANGED'):
                        with preflight.qualification_batch(value) as checked:
                            with self.assertRaises(TypeError):
                                checked['records'].append({})
                            preflight._validate_for_capture(checked)
                            preflight._validate_for_capture(checked)
                            separate.assert_not_called()
                            path.write_text('{"changed": true}')
                    initial.assert_called_once_with(value)
                    preflight._validate_for_capture(checked)
                    separate.assert_called_once_with(checked)

    def test_alternate_inspector_is_recorded_and_replayed_with_the_native_context(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            report = root / 'contexts.json'
            original = str(Path(sys.executable).resolve())
            alternate = root / 'alternate-clang'
            alternate.write_text('#!/bin/sh\nexit 1\n')
            alternate.chmod(0o755)
            context = {'workingDirectory': str(root), 'contextIdentity': 'ctx'}
            report.write_text(json.dumps({'records': [{
                'context': context, 'inspection': {'snapshot': {
                    'dependencyManifest': {'compilerCommand': [original]}}}}]}))
            value = {'eligibilityInventoryIdentity': 'roster',
                     'records': [{'contextIdentity': 'ctx', 'inspectionReportPath': str(report),
                                  'inspectionReportDigest': digest(report)}]}

            def acquire(ctx, compiler, output, **options):
                self.assertEqual(compiler, str(alternate))
                self.assertEqual(ctx, context)
                output.mkdir()
                receipt = {'context': ctx, 'inspectionCompiler': compiler, 'target': 'riscv64',
                           'nativeInputIdentity': 'native', 'analysisInputIdentity': 'analysis'}
                (output / 'native-input.json').write_text(json.dumps(receipt))
                return receipt

            with patch.multiple(preflight, validate_eligibility=lambda _: None,
                                validate_context=lambda _: None, validate_dependencies=lambda _: None):
                with patch.object(native_input, 'acquire', side_effect=acquire):
                    receipt = preflight.acquire(value, 'ctx', root / 'result',
                        mode='native-input', inspection_compiler=str(alternate))
                self.assertEqual(receipt['inspectionCompilerOverride'], {
                    'discoveryCompiler': original, 'nativeInputCompiler': str(alternate),
                    'nativeInputCompilerDigest': digest(alternate)})
                with patch.object(native_input, 'replay', return_value={'replayed': True}) as replay:
                    self.assertEqual(preflight.replay(receipt, value, root / 'replay'), {'replayed': True})
                    replay.assert_called_once()
                    alternate.write_text('#!/bin/sh\nexit 2\n')
                    forged = {k: v for k, v in receipt.items() if k != 'preflightIdentity'}
                    forged['preflightIdentity'] = identity(forged)
                    with self.assertRaisesRegex(ValueError, 'NATIVE_INSPECTOR_MISMATCH'):
                        preflight.replay(forged, value, root / 'changed')
                    replay.assert_called_once()
