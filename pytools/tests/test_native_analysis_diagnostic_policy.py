"""Check diagnostic flags and replay provenance at the native analysis boundary."""
from copy import deepcopy
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

from riscv2x86_py import project_native_binding, project_native_input as native
from riscv2x86_py.project_acquisition import StageFailure
from riscv2x86_py.project_build_records import identity, record
from riscv2x86_py.project_compile_context import derive


@skipUnless(shutil.which('gcc'), 'host GCC required')
class DiagnosticPolicyTests(TestCase):
    def test_capture_replay_and_binding_share_policy_while_old_receipts_stay_strict(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'source.c'
            source.write_text('int main(void) { return 0; }\n')
            gcc = shutil.which('gcc')
            context = derive(record([gcc, '-std=gnu11', '-c', str(source)],
                                    root, {'kind': 'explicit-project-profile'}))
            real_run = subprocess.run
            macros = real_run([gcc, '-std=gnu11', '-E', '-dM', '-x', 'c', '-'],
                              input=b'', capture_output=True, check=True).stdout
            warning = b'warning: expression result unused [-Wunused-value]\n'
            reject_type = False

            def run(command, **kwargs):
                if command[0] != str(Path(sys.executable).resolve()):
                    return real_run(command, **kwargs)
                if '-dM' in command:
                    return SimpleNamespace(returncode=0, stdout=macros, stderr=b'')
                if reject_type:
                    return SimpleNamespace(returncode=1, stdout=b'',
                                           stderr=b"error: unknown type name '_Float32'\n")
                ast = json.dumps({'kind': 'TranslationUnitDecl', 'id': '0x1'}).encode()
                stderr = warning if '-Wno-error=unused-value' in command else b''
                return SimpleNamespace(returncode=0, stdout=ast, stderr=stderr)

            with patch.object(native.subprocess, 'run', side_effect=run):
                strict = native.acquire(context, sys.executable, root / 'strict', target='x86_64')
                self.assertNotIn('diagnosticPolicy', strict['analysisInput'])
                self.assertTrue(native.replay(strict, root / 'strict-replay')['nativeInputReplayComplete'])

                relaxed = native.acquire(context, sys.executable, root / 'relaxed',
                    target='x86_64', diagnostic_policy=native.RETAIN_ANALYSIS_WARNINGS)
                capture = next(r for r in relaxed['commands'] if r['stage'] == 'inspection-native-input')
                flags = (*native.STRICT_DIAGNOSTIC_FLAGS, *native.EXPRESSION_WARNING_FLAGS)
                self.assertEqual(capture['command'][:-6][capture['command'].index('-Werror'):], list(flags))
                self.assertEqual(Path(capture['stderrPath']).read_bytes(), warning)
                export = project_native_binding.export_command(
                    relaxed, 'frontend', source, root / 'report.json', root)
                self.assertEqual(export[-9:-2], list(flags))
                self.assertNotEqual(strict['analysisInputIdentity'], relaxed['analysisInputIdentity'])
                self.assertTrue(native.replay(relaxed, root / 'relaxed-replay')['nativeInputReplayComplete'])

                forged = deepcopy(relaxed)
                forged.pop('nativeInputIdentity')
                command = next(r['command'] for r in forged['commands']
                               if r['stage'] == 'inspection-native-input')
                command[command.index('-Wno-error=unused-value')] = '-Wno-error'
                forged['nativeInputIdentity'] = identity(forged)
                with self.assertRaisesRegex(ValueError, 'NATIVE_INPUT_DIAGNOSTIC_COMMAND_MISMATCH'):
                    native.validate_artifacts(forged)

                reject_type = True
                with self.assertRaises(StageFailure):
                    native.acquire(context, sys.executable, root / 'type-error', target='x86_64',
                                   diagnostic_policy=native.RETAIN_ANALYSIS_WARNINGS)
                self.assertFalse((root / 'type-error/native-input.json').exists())
