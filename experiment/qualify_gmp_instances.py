#!/usr/bin/env python3
"""Run native preprocessing qualification for a Phase240 discovery roster."""
import argparse
from collections import Counter, defaultdict
from contextlib import nullcontext, redirect_stdout, redirect_stderr
import json
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'pytools'))
from riscv2x86_py.project_acquisition import StageFailure
from riscv2x86_py.project_build_records import identity
from riscv2x86_py import project_native_macro_preflight as preflight
from riscv2x86_py.project_native_input import RETAIN_ANALYSIS_WARNINGS
from riscv2x86_py.project_tool_resolution import resolve_executable
from riscv2x86_py.project_compile_context import digest, read_content


def load(path):
    return json.loads(read_content(path))


def checked_roster(root):
    discovery = load(root / 'discovery.json')
    eligibility = load(root / 'eligibility.json')
    for value, schema, key in (
        (discovery, 'riscv2x86.gmp-captured-build-discovery.v1', 'discoveryIdentity'),
        (eligibility, 'riscv2x86.project-instance-eligibility.v1', 'eligibilityInventoryIdentity'),
    ):
        if value.get('schemaVersion') != schema or value.get(key) != identity({
            name: item for name, item in value.items() if name != key
        }):
            raise ValueError(f'Invalid roster evidence: {key}')
    if (discovery['eligibilityInventoryIdentity'] != eligibility['eligibilityInventoryIdentity']
            or discovery['activationLedgerIdentity'] != eligibility['discoveryLedgerIdentity']):
        raise ValueError('Discovery and eligibility refer to different captures')
    records = eligibility['records']
    instances = discovery['instances']
    if not records or len(records) != eligibility['occurrenceCount'] or len(instances) != (
            discovery['inspectionAstOccurrenceCount']):
        raise ValueError('Inconsistent discovery occurrence counts')
    record_keys = {(row['occurrenceIdentity'], row['contextIdentity'], row['eligibilityIdentity'])
                   for row in records}
    instance_keys = {(row['occurrenceIdentity'], row['contextIdentity'], row['eligibilityIdentity'])
                     for row in instances}
    if record_keys != instance_keys or len(records) != len(instances) or len({
        row['occurrenceIdentity'] for row in records
    }) != len(records):
        raise ValueError('Discovery occurrence identities differ from the eligibility roster')
    groups = defaultdict(list)
    for row in records:
        groups[row['contextIdentity']].append(row)
    return discovery, eligibility, groups


def run_stage(root, command):
    log = root.with_suffix('.log')
    start = time.monotonic()
    with log.open('xb') as stream:
        result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=False)
    return {'exitCode': result.returncode, 'log': str(log), 'wallSeconds': time.monotonic() - start}


def capture_stage(output, eligibility, context_id, timeout, **options):
    log = output.with_suffix('.log')
    start = time.monotonic()
    code = 0
    with log.open('x', encoding='utf-8') as stream, redirect_stdout(stream), redirect_stderr(stream):
        try:
            preflight.acquire(eligibility, context_id, output, timeout, **options)
        except StageFailure as exc:
            code = exc.code if exc.code >= 0 else 128 - exc.code
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
            print(json.dumps({'error': type(exc).__name__, 'detail': str(exc)}), file=sys.stderr)
            code = 2
    return {'exitCode': code, 'log': str(log), 'wallSeconds': time.monotonic() - start}


def checked_receipt(path, *, identity_key, schema):
    value = load(path)
    if value.get('schemaVersion') != schema or value.get(identity_key) != identity({
        key: item for key, item in value.items() if key != identity_key
    }):
        raise ValueError(f'Invalid receipt {path}')
    return value


def capture_context(cli, eligibility, context_id, output, timeout, frontend,
                    *, retain_expression_warnings=False, inspection_compiler=None):
    inventory_id = eligibility['eligibilityInventoryIdentity']
    output.mkdir()
    exact_dir = output / 'exact'
    exact = capture_stage(exact_dir, eligibility, context_id, timeout, mode='exact')
    result = {'exact': exact, 'status': 'preprocessing_unresolved'}
    exact_path = exact_dir / 'preflight.json'
    if not exact_path.is_file():
        return result
    receipt = checked_receipt(exact_path, identity_key='preflightIdentity',
                              schema='riscv2x86.native-macro-preflight.v1')
    if (receipt['contextIdentity'] != context_id
            or receipt['eligibilityInventoryIdentity'] != inventory_id):
        raise ValueError('Exact receipt does not belong to the selected context and roster')
    exact['receipt'] = str(exact_path)
    exact['receiptDigest'] = digest(exact_path)
    exact['firstDifference'] = receipt.get('firstDifference')
    matched = (exact['exitCode'] == 0 and receipt['nativePreprocessingComplete'] is True
               and receipt['sourcePreprocessingMatched'] is True
               and receipt['firstDifference'] is None)
    mismatch = (exact['exitCode'] != 0 and receipt['nativePreprocessingComplete'] is True
                and receipt['sourcePreprocessingMatched'] is False
                and receipt['firstDifference'] is not None)
    if matched:
        result['status'] = 'exact_preprocessing_matched'
    elif mismatch:
        result['status'] = 'exact_preprocessing_mismatch'
    if not mismatch and not (matched and (frontend or inspection_compiler)):
        return result

    native_dir = output / 'native'
    native = capture_stage(native_dir, eligibility, context_id, timeout, mode='native-input',
                           diagnostic_policy=RETAIN_ANALYSIS_WARNINGS if retain_expression_warnings else None,
                           inspection_compiler=inspection_compiler)
    result['nativeInput'] = native
    if native['exitCode'] != 0:
        return result
    path = native_dir / 'preflight.json'
    receipt = checked_receipt(path, identity_key='preflightIdentity',
                              schema='riscv2x86.native-macro-analysis.v1')
    if (receipt['contextIdentity'] != context_id
            or receipt['eligibilityInventoryIdentity'] != inventory_id
            or receipt['nativeInputConsumed'] is not True
            or receipt['inspectionParsingComplete'] is not True):
        raise ValueError('Native input receipt does not confirm the selected context and roster')
    native['receipt'] = str(path)
    native['receiptDigest'] = digest(path)
    if 'inspectionCompilerOverride' in receipt:
        native['inspectionCompilerOverride'] = receipt['inspectionCompilerOverride']
    native_path = Path(receipt['nativeInputReceiptPath'])
    if digest(native_path) != receipt['nativeInputReceiptDigest']:
        raise ValueError('Native input receipt changed')
    result['status'] = 'native_preprocessed_input_checked'
    if frontend:
        binding_dir = output / 'binding'
        binding = run_stage(binding_dir, [*cli, 'bind-native', '--native-input-receipt',
                            str(native_path), '--frontend', str(frontend), '--timeout-seconds',
                            str(timeout), '--output', str(binding_dir)])
        result['binding'] = binding
        if binding['exitCode'] == 0:
            bundle_path = binding_dir / 'binding-bundle.json'
            bundle = checked_receipt(bundle_path, identity_key='bindingBundleIdentity',
                                     schema='riscv2x86.native-instance-binding-bundle.v1')
            if (bundle['nativeInputReceiptDigest'] != receipt['nativeInputReceiptDigest']
                    or bundle['analysisInputIdentity'] != receipt['analysisInputIdentity']
                    or bundle['derivedInputInstanceBindingComplete'] is not True):
                raise ValueError('Native binding does not confirm the selected analysis input')
            binding.update(bundle=str(bundle_path), bundleDigest=digest(bundle_path),
                           nativeOccurrenceCount=bundle['occurrenceCount'])
            result['status'] = 'native_derived_input_bound'
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--discovery-dir', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--frontend', type=Path)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument('--limit-contexts', type=int)
    selection.add_argument('--context-identity', action='append',
                           help='Run only this captured context. Repeat to select several.')
    parser.add_argument('--retain-expression-warnings', action='store_true',
                        help='Keep the registered expression diagnostics as warnings during native qualification')
    parser.add_argument('--inspection-compiler',
                        help='Alternate Clang for native GCC preprocessed input')
    parser.add_argument('--independent-eligibility-per-stage', action='store_true',
                        help='Replay the full eligibility roster at every stage for timing comparison')
    parser.add_argument('--timeout-seconds', type=int, default=300)
    args = parser.parse_args(argv)
    if args.timeout_seconds < 1 or (args.limit_contexts is not None and args.limit_contexts < 1):
        parser.error('Timeout and context limit must be positive')
    try:
        started = time.monotonic()
        root = args.discovery_dir.resolve(strict=True)
        output = args.output.absolute()
        frontend = args.frontend.resolve(strict=True) if args.frontend else None
        inspector = (str(resolve_executable(args.inspection_compiler))
                     if args.inspection_compiler else None)
        snapshots = {root / name: digest(root / name) for name in ('eligibility.json', 'discovery.json')}
        if inspector:
            snapshots[Path(inspector)] = digest(inspector)
        discovery, eligibility, groups = checked_roster(root)
        selected_ids = set(args.context_identity or [])
        unknown = selected_ids.difference(groups)
        if unknown:
            raise ValueError('Unknown context identities: ' + ', '.join(sorted(unknown)))
        output.mkdir()
        cli = [sys.executable, str(Path(__file__).resolve().with_name('preflight_project_macros.py'))]
        shared = not args.independent_eligibility_per_stage
        check_started = time.monotonic()
        if not shared:
            check = run_stage(output / 'verify-eligibility', [
                *cli, 'verify-eligibility', '--input', str(root / 'eligibility.json')])
            if check['exitCode'] != 0:
                raise ValueError(f"Eligibility replay failed. See {check['log']}")
        with preflight.qualification_batch(eligibility) if shared else nullcontext(eligibility) as checked:
            initial_check_seconds = time.monotonic() - check_started
            contexts, occurrences = [], []
            for index, (context_id, rows) in enumerate(sorted(groups.items()), 1):
                selected = (context_id in selected_ids if selected_ids else
                            args.limit_contexts is None or index <= args.limit_contexts)
                evidence = {'status': 'not_run'}
                if selected:
                    print(f'Inspection context {index}/{len(groups)} ({len(rows)} occurrences)', flush=True)
                    try:
                        evidence = capture_context(cli, checked, context_id, output / f'context-{index:03}',
                                                   args.timeout_seconds, frontend,
                                                   retain_expression_warnings=args.retain_expression_warnings,
                                                   inspection_compiler=inspector)
                    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                        evidence = {'status': 'evidence_error', 'detail': str(exc),
                                    'artifactDirectory': str(output / f'context-{index:03}')}
                contexts.append({'contextIdentity': context_id, 'occurrenceCount': len(rows), **evidence})
                occurrences.extend({'occurrenceIdentity': row['occurrenceIdentity'],
                                    'contextIdentity': context_id, 'translationUnit': row['translationUnit'],
                                    'contextEvidenceStatus': evidence['status'],
                                    'translationEligibility': 'pending',
                                    'originalSourceInstanceBindingComplete': False}
                                   for row in rows)
            check_end_started = time.monotonic()
        final_check_seconds = time.monotonic() - check_end_started
        if any(digest(path) != expected for path, expected in snapshots.items()):
            raise ValueError('Discovery input changed during qualification')
        summary = {
            'schemaVersion': 'riscv2x86.gmp-instance-qualification.v1',
            'scope': 'native-preprocessing-and-derived-input-qualification',
            'discoveryIdentity': discovery['discoveryIdentity'],
            'eligibilityInventoryIdentity': eligibility['eligibilityInventoryIdentity'],
            'contextCount': len(contexts), 'occurrenceCount': len(occurrences),
            'contextStatusCounts': dict(Counter(row['status'] for row in contexts)),
            'occurrenceStatusCounts': dict(Counter(row['contextEvidenceStatus'] for row in occurrences)),
            'translationQualifiedOccurrenceCount': 0, 'endToEndEligibilityAssessed': False,
            'eligibilityReplayMode': 'batch-snapshot' if shared else 'independent-per-stage',
            'initialEligibilityWallSeconds': initial_check_seconds,
            'finalEligibilityWallSeconds': final_check_seconds,
            'totalWallSeconds': time.monotonic() - started,
            'contexts': contexts, 'occurrences': occurrences,
        }
        with (output / 'qualification.json').open('x', encoding='utf-8') as stream:
            json.dump(summary, stream, ensure_ascii=False, indent=2)
        print(json.dumps({key: value for key, value in summary.items()
                          if key.endswith(('Count', 'Counts', 'Seconds', 'Mode'))}, ensure_ascii=False))
        accepted = {'native_derived_input_bound'} if frontend else {
            'exact_preprocessing_matched', 'native_preprocessed_input_checked'}
        return 0 if all(row['status'] in accepted for row in contexts) else 3
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f'GMP qualification input or execution error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
