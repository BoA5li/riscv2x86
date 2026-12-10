#!/usr/bin/env python3
"""Report supplemental target build evidence from a checked GMP shared batch."""
import argparse
from collections import Counter
from dataclasses import asdict
import json
from pathlib import Path
import re
import shutil
import sys
from types import SimpleNamespace

# Load the verifier from PYTHONPATH before the qualification scripts add
# their own worktree to sys.path. Historical preflight receipts bind this path.
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_original_evaluation, native_project_evaluation
from riscv2x86_py.l0_artifact_manifest import load_l0_artifact_manifest
from riscv2x86_py.l0_build_matrix import (
    _inspect_elf, _run, _runtime_load, _sanitizer_finding, _target_elf_abi_error,
    _target_triple_error, render_link_template,
)
from riscv2x86_py.l0_manifest_builder import OPTIMIZATIONS, SANITIZERS
from riscv2x86_py.native_toolchain_environment import operation
from riscv2x86_py.runtime_dependency_binding import repository_root, resolve_runtime_contracts
from riscv2x86_py.translation_validation import translation_artifact_from_dict
from riscv2x86_py.verification_session import session

from batch_gmp_shared import RECORD, SCHEMA as BATCH
from evaluate_gmp_shared import SCHEMA as FORMAL
from prepare_gmp_evaluation import frozen_input, index

SCHEMA = 'riscv2x86.gmp-l0-supplement.v1'
PROMOTED = re.compile(r'^(.*:\d+:\d+:) error: (.+) \[-Werror,-W([a-z0-9][a-z0-9-]*)\]$')
WARNING = re.compile(r'^(.*:\d+:\d+:) warning: (.+) \[-W([a-z0-9][a-z0-9-]*)\]$')
GCC_CELLS = tuple(f'gcc-{opt[1:]}-{s}' for opt in OPTIMIZATIONS for s in SANITIZERS)


def warning_records(stderr):
    warnings = Counter()
    for line in stderr.splitlines():
        if not re.search(r'(?:^|:\s+)warning:', line):
            continue
        match = WARNING.fullmatch(line.strip())
        if not match:
            raise ValueError('Unstructured compiler warning: ' + line.strip())
        warnings[match.groups()] += 1
    return warnings


def baseline_scope(detail):
    probe = detail.get('baselineWarningProbe', {})
    if (detail.get('cell') != 'clang-O0-none' or detail.get('stage') != 'compile'
            or probe.get('status') != 'all_reported_errors_reproduced'
            or probe.get('unmatched') != [] or not probe.get('matched')):
        return None
    expected = Counter()
    for line in probe['matched']:
        match = PROMOTED.fullmatch(line)
        if match is None:
            raise ValueError('Invalid retained Phase273 diagnostic: ' + line)
        expected[match.groups()] += 1
    return expected


def verify_baseline(wanted, baseline, candidate):
    return {
        'reproducedInBaseline': list(wanted.elements()) if wanted <= baseline else [],
        'missingFromBaseline': list((wanted - baseline).elements()),
        'missingFromCandidate': list((wanted - candidate).elements()),
        'candidateOnly': list((candidate - baseline).elements()),
    }


def run_clang(detail, expected, spec, attempt, out):
    report = {'profile': 'clang-O0-none-baseline-warnings', 'status': 'inconclusive',
              'allowWarningCategories': sorted({parts[2] for parts in expected}), 'steps': {}}
    source, target = detail['sourceInput'], detail['targetInput']
    refs = [source, target]
    d.verify_snapshots(refs)
    translation = translation_artifact_from_dict(attempt['translationArtifact'])
    if detail['translationIdentity'] != translation.identity:
        raise ValueError('Phase273 warning evidence differs from its translation')
    deps = resolve_runtime_contracts((translation.runtime_contract_id,))
    profile = spec['profiles']['target']
    argv = detail['arguments']
    flags = [a for a in profile['compile']['flags'] if not a.startswith('-O')]
    expected_flags = [*flags, '-O0', '-fPIC', '-Werror',
                      *('-I' + item for item in deps.include_directories)]
    if (argv[:2] != ['clang', '-c'] or argv[2:-3] != expected_flags
            or argv[-3:-1] != [target['path'], '-o']):
        raise ValueError('Phase273 compile command differs from captured profile')
    clang = shutil.which('clang', path=profile['environment']['PATH'])
    if clang is None:
        return dict(report, reason='clang_unavailable')
    refs.append(d.snapshot(clang))
    obj, library = out / 'candidate.o', out / 'candidate.so'
    lib = profile['library']
    replacements = {i['argumentIndex']: Path(i['path']) for i in lib['inputs']}
    replacements[profile['object']['argumentIndex']] = Path('{object}')
    link_template = d._argv(lib, '{output}', replacements)[1:]
    refs.extend(lib['inputs'])
    refs.extend(d.snapshot(p) for p in deps.library_paths)
    refs.extend(d.snapshot(repository_root() / 'runtime/include' / h) for h in deps.headers)
    # Link records also carry argumentIndex. Snapshot comparison uses only
    # file-identity fields.
    refs = [{k: ref[k] for k in ('path', 'resolvedPath', 'digest')} for ref in refs]
    d.verify_snapshots(refs)
    report['inputReferences'] = refs
    out.mkdir()
    timeout = spec['timeoutSeconds']
    controlled = [*expected_flags, '-fno-color-diagnostics', '-fdiagnostics-show-option',
                  *('-Wno-error=' + name for name in report['allowWarningCategories'])]

    def step(label, command):
        result = _run(command, out, timeout)
        report['steps'][label] = {'arguments': list(command), **asdict(result)}
        return result

    def run():
        with operation(profile['environment'], {}):
            triple = step('compilerTriple', (clang, '-dumpmachine'))
            if triple.returncode or triple.timed_out or _target_triple_error(triple.stdout):
                return 'inconclusive', 'target_compiler_not_x86_64'
            base = step('baselineSyntax', (clang, '-fsyntax-only', *controlled, source['path']))
            if base.returncode or base.timed_out:
                return 'inconclusive', 'baseline_syntax_probe_blocked'
            built = step('candidateCompile', (clang, '-c', *controlled, target['path'], '-o', str(obj)))
            if built.returncode or built.timed_out:
                return 'failed', 'candidate_compile_failed'
            try:
                comparison = verify_baseline(expected, warning_records(base.stderr),
                                             warning_records(built.stderr))
            except ValueError as exc:
                return 'inconclusive', str(exc)
            report['warningComparison'] = comparison
            if comparison['missingFromBaseline']:
                return 'inconclusive', 'prior_warnings_not_reproduced'
            if comparison['candidateOnly']:
                return 'failed', 'candidate_only_warnings'
            linked = step('candidateLink', (clang, *render_link_template(link_template, obj, library),
                                           *('-L' + p for p in deps.library_directories),
                                           *('-l' + name for name in deps.libraries)))
            if linked.returncode or linked.timed_out or linked.stderr.strip():
                return 'failed', 'candidate_link_failed_or_diagnosed'
            report['elf'] = {}
            for kind, path in [('object', obj), ('shared_library', library)]:
                elf, detail = _inspect_elf(path, out, _run, timeout)
                error = _target_elf_abi_error(elf, artifact_kind=kind) if elf else detail
                if error:
                    return 'failed', error
                report['elf'][kind] = {**asdict(elf), 'file': d.snapshot(path)}
            load = _runtime_load(library, clang, (), SimpleNamespace(
                link_kind='shared_library', runtime_timeout_seconds=timeout), 'supplement', out,
                lambda cmd, cwd, seconds: step('loadHarnessBuild' if cmd[0] == clang else 'load', cmd))
            if load.returncode or load.timed_out or _sanitizer_finding(load):
                return 'failed', 'candidate_runtime_load_failed'
            return 'verified', 'target_compile_link_elf_and_load_verified'

    try:
        report['status'], report['reason'] = run()
    except OSError as exc:
        report.update(status='inconclusive', reason=str(exc))
    d.verify_snapshots(refs)
    return report


def gcc_profile(cells, manifest_path):
    symbols = {a['undefinedSymbol'] for row in cells
               if (a := row.get('runtimeLoadAttribution'))}
    if not symbols:
        return None
    by_id = index(cells, lambda row: row['id'])
    manifest_ref = d.snapshot(manifest_path)
    manifest = load_l0_artifact_manifest(manifest_ref['path'], manifest_ref['digest'])
    result = []
    for ident in GCC_CELLS:
        cell = by_id.get(ident, {'id': ident, 'status': 'not_run'})
        expected = manifest.targets[ident]
        unresolved = sorted(symbols.intersection(expected.object_elf.undefined_symbols)
                            | symbols.intersection(expected.elf.undefined_symbols))
        result.append({'cell': cell, 'unresolvedAttributedSymbols': unresolved,
                       'referenceObjectDigest': expected.object_digest})
    verified = all(row['cell']['status'] == 'verified'
                   and row['cell'].get('runtimeExitCode') == 0
                   and row['cell'].get('artifactDigest') == manifest.targets[row['cell']['id']].artifact_digest
                   and not row['unresolvedAttributedSymbols'] for row in result)
    return {'profile': 'gcc-existing-L0-submatrix', 'status': 'verified' if verified else 'not_verified',
            'evidenceMode': 'reuse_checked_cells', 'manifest': manifest_ref,
            'attributedSymbols': sorted(symbols), 'cells': result}


def checked_context(ctx, cache):
    cid = ctx['contextIdentity']
    if cid not in cache:
        cp, checkpoint = frozen_input(ctx['checkpoint']['path'], RECORD, 'batchContextIdentity')
        formal_ref, formal = frozen_input(checkpoint['formal']['path'], FORMAL, 'sharedResultIdentity')
        if (cp != ctx['checkpoint'] or formal_ref != checkpoint['formal']
                or checkpoint['contextIdentity'] != cid):
            raise ValueError('Supplement context checkpoint mismatch')
        d.verify_snapshot(formal['evaluation'])
        acquired = native_original_evaluation.check(formal['evaluation']['path'])
        original = d.read(acquired['evaluationResult']['path'])
        cache[cid] = (formal, original, Path(formal_ref['path']).parent)
    return cache[cid]


def checked_attempt(row, formal, original, root):
    attempt_ref, = row['formalAttempts']
    if row not in formal['instances']:
        raise ValueError('Supplement candidate differs from checked context')
    attempt, = [a for a in original['attempts']
                if a['attemptArtifactId'] == attempt_ref['attemptArtifactId']
                and a['fragmentId'] == row['fragmentId']]
    layer, = [l for l in attempt['validation']['layers'] if l['level'] == 'L0']
    strict, = [l for l in attempt_ref['layers'] if l['level'] == 'L0']
    if any(layer[k] != v for k, v in strict.items()):
        raise ValueError('Supplement L0 evidence differs from checked context')
    layer_root = root / 'evaluation/evaluation' / ('project-' + attempt_ref['attemptArtifactId'] + '-L0')
    return attempt, layer, strict, layer_root


def evaluate(progress, output, counts):
    ref, batch = frozen_input(progress, BATCH, 'batchResultIdentity')
    contexts = index(batch['contexts'], lambda row: row['contextIdentity'])
    selected = [row for row in batch['instances'] if row['translationOutcome'] == 'emitted'
                and any(l['level'] == 'L0' and l['status'] in ('failed', 'inconclusive')
                        for a in row['formalAttempts'] for l in a['layers'])]
    if len(selected) != sum(counts.values()):
        raise ValueError(f'Expected {sum(counts.values())} selected candidates, got {len(selected)}')
    output.mkdir()
    checked = {}
    rows = []
    for row in selected:
        formal, original, root = checked_context(contexts[row['contextIdentity']], checked)
        attempt, layer, strict, layer_root = checked_attempt(row, formal, original, root)
        detail = json.loads(layer['detail'])
        if layer['status'] == 'inconclusive' and isinstance(detail, dict) and (scope := baseline_scope(detail)):
            failure = layer_root / 'reference-build-failure.json'
            if d.digest(failure) != layer['evidenceIdentity'] or d.read(failure) != detail:
                raise ValueError('Reference-build failure is not bound to L0 evidence')
            spec = native_project_evaluation.check(root / 'project.json')
            for side in ('source', 'target'):
                if detail[side + 'Input']['digest'] != native_project_evaluation.expected_input_digest(spec, side):
                    raise ValueError('Supplement input differs from checked project: ' + side)
            report = run_clang(detail, scope, spec, attempt, output / f'candidate-{len(rows)+1:02}')
        elif layer['status'] == 'failed' and isinstance(detail, list):
            report = gcc_profile(detail, layer_root / 'reference/l0-artifact-manifest.json')
        else:
            report = None
        if report is None:
            raise ValueError('No supported supplemental profile for ' + row['occurrenceIdentity'])
        rows.append({k: row[k] for k in ('occurrenceIdentity', 'contextIdentity', 'fragmentId')}
                    | {'strictL0': strict, 'supplement': report})
    profiles = Counter(row['supplement']['profile'] for row in rows)
    if profiles != counts:
        raise ValueError(f'Unexpected supplemental profile counts: {profiles}')
    d.verify_snapshot(ref)
    summary = {name: dict(Counter(row['supplement']['status'] for row in rows
                                 if row['supplement']['profile'] == name)) for name in profiles}
    return d.seal({'schemaVersion': SCHEMA, 'strictBatch': ref, 'tool': d.snapshot(__file__),
                   'profileStatusCounts': summary,
                   'semanticApproval': False, 'candidates': rows}, 'supplementIdentity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--progress', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--expect-clang', type=int, required=True)
    parser.add_argument('--expect-gcc', type=int, required=True)
    args = parser.parse_args()
    counts = Counter({'clang-O0-none-baseline-warnings': args.expect_clang,
                      'gcc-existing-L0-submatrix': args.expect_gcc})
    if min(counts.values()) < 0 or not sum(counts.values()):
        parser.error('supply nonnegative profile counts and at least one candidate')
    try:
        with session():
            report = evaluate(args.progress, args.output.resolve(), +counts)
        path = args.output / 'supplement.json'
        with path.open('x', encoding='utf-8') as stream:
            json.dump(report, stream, indent=2)
            stream.write('\n')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'GMP supplemental L0 evidence error: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(report['profileStatusCounts'], sort_keys=True))
    print(path.resolve())
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
