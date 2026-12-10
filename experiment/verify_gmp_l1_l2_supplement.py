#!/usr/bin/env python3
"""Continue checked supplemental GMP builds through finite L1 and interface L2."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import shutil
import sys

# Load the evidence verifier before any experiment helper overrides sys.path.
from riscv2x86_py import l2_compiler_interface as interface
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py.l1_process_assessment import POLICY
from riscv2x86_py import program_l1_execution as finite
from riscv2x86_py.evaluation import _replace, load_evaluation_request
from riscv2x86_py.l0_artifact_manifest import load_l0_artifact_manifest
from riscv2x86_py.translation_validation import (
    ProgramArtifact, ValidationLevel, program_artifact_from_dict, translation_artifact_from_dict,
)
from riscv2x86_py.verification_session import session

from prepare_gmp_evaluation import frozen_input, index, occurrence_key
from verify_gmp_l0_supplement import (
    BATCH, SCHEMA as L0_SUPPLEMENT, checked_attempt, checked_context, gcc_profile,
)

SCHEMA = 'riscv2x86.gmp-l1-l2-supplement.v1'
GCC_CELL = 'gcc-O0-none'


def target_build(supplement, layer, layer_root, candidate, translation_identity):
    if supplement['status'] != 'verified':
        raise ValueError('Supplemental L0 was not verified')
    if supplement['profile'] == 'clang-O0-none-baseline-warnings':
        strict = json.loads(layer['detail'])
        d.verify_snapshots(supplement['inputReferences'])
        compile_step, link, load = (supplement['steps'][key] for key in ('candidateCompile', 'candidateLink', 'load'))
        if (strict['translationIdentity'] != translation_identity or strict['targetInput'] != candidate
                or candidate not in supplement['inputReferences'] or candidate['path'] not in compile_step['arguments']
                or '-O0' not in compile_step['arguments']
                or not all(s['returncode'] == 0 and not s['timed_out'] for s in (compile_step, link, load))):
            raise ValueError('Supplemental Clang input or build steps invalid')
        obj = supplement['elf']['object']['file']
        library = supplement['elf']['shared_library']['file']
        if (compile_step['arguments'][-2:] != ['-o', obj['path']]
                or obj['path'] not in link['arguments'] or library['path'] not in link['arguments']
                or load['arguments'][-1:] != [library['path']]):
            raise ValueError('Supplemental Clang artifact binding mismatch')
        result = {'cell': 'clang-O0-none-baseline-warnings', 'object': obj, 'library': library}
    elif supplement['profile'] == 'gcc-existing-L0-submatrix':
        manifest_path = layer_root / 'reference/l0-artifact-manifest.json'
        if gcc_profile(json.loads(layer['detail']), manifest_path) != supplement:
            raise ValueError('Supplemental GCC cells differ from the checked matrix')
        manifest = load_l0_artifact_manifest(manifest_path, supplement['manifest']['digest'])
        expected = manifest.targets[GCC_CELL]
        obj = d.snapshot(layer_root / 'reference/verify' / (GCC_CELL + '.o'))
        library = d.snapshot(layer_root / 'reference/target.so')
        if (obj['digest'] != expected.object_digest or library['digest'] != expected.artifact_digest
                or manifest.translation_identity != translation_identity):
            raise ValueError('Supplemental GCC artifact binding mismatch')
        result = {'cell': GCC_CELL, 'object': obj, 'library': library}
    else:
        raise ValueError('Unknown supplemental L0 profile')
    d.verify_snapshots([result['object'], result['library']])
    return result


def deploy(spec, source_profile, target, work):
    """Relink the captured test entry with the exact supplemental library."""
    profile = spec['profiles']['target']
    source_library = source_profile['library']
    elf = d.parse(Path(target['library']['path']).read_bytes())
    soname = elf['soname']
    target_elf = d.parse(Path(target['object']['path']).read_bytes())
    captured_object = d.parse(Path(profile['object']['path']).read_bytes())
    if (elf['machine'] != profile['machine'] or elf['elfType'] != 3
            or target_elf['machine'] != profile['machine'] or target_elf['elfType'] != 1
            or not soname or Path(soname).name != soname or soname in ('.', '..')
            or soname != d.parse(Path(profile['library']['originalOutput']['path']).read_bytes())['soname']
            or d.definitions(target_elf) != d.definitions(captured_object)):
        return None, {'status': 'inconclusive', 'reason': 'supplemental_target_interface_mismatch'}
    stage = work / 'deploy'
    stage.mkdir()
    library = stage / 'lib' / soname
    library.parent.mkdir()
    shutil.copyfile(target['library']['path'], library)
    library_ref = d.snapshot(library)
    if library_ref['digest'] != target['library']['digest']:
        raise ValueError('Supplemental library changed during staging')
    entry = stage / 'test-entry'
    argv = d._argv(profile['entry'], entry,
                   {i: library for i in profile['entryLibraryPositions']}, str(library.parent))
    code, failure = project.command(argv, profile['entry']['directory'], profile['environment'],
                                    stage / 'entry-link', spec['timeoutSeconds'])
    info = {'entryLinkFiles': [d.snapshot(stage / 'entry-link' / name)
                              for name in ('execution.json', 'stdout.log', 'stderr.log')],
            'returnCode': code, 'failureReason': failure, 'library': library_ref,
            'sourceLibrary': source_library, 'soname': soname}
    if code or failure:
        return None, dict(info, status='inconclusive', reason='supplemental_test_entry_link_failed')
    ref = d.snapshot(entry)
    entry_elf = d.parse(entry.read_bytes())
    if (entry_elf['machine'] != profile['machine'] or entry_elf['elfType'] not in (2, 3)
            or entry_elf['interpreter'] != spec['targetLoader']['path']
            or soname not in entry_elf['needed']):
        return None, dict(info, status='inconclusive', reason='supplemental_entry_elf_binding_mismatch')
    info['program'] = ref
    return ProgramArtifact('target', ref['path'], 'executable', ref['digest']), info


def loader_matches(log, soname, library):
    """Require the loader to name the exact staged object for this SONAME."""
    pattern = re.compile(r'^\s*' + re.escape(soname) + r'\s*=>\s*(.*?)\s+\(0x[0-9a-fA-F]+\)\s*$')
    paths = [Path(match[1]) for line in log.splitlines() if (match := pattern.fullmatch(line))]
    return len(paths) == 1 and paths[0].is_absolute() and str(paths[0].resolve()) == library['resolvedPath']


def run_l1(spec, source, target, work):
    source_record = project.build_record(source, spec, 'source')
    program, deployment = deploy(spec, source_record, target, work)
    if program is None:
        return deployment
    observation_root = work / 'observations'
    observation = project.observe(spec, source, program, observation_root)
    comparison = finite.assess(spec, observation)
    loader_evidence = {}
    for side, library in (('source', source_record['library']), ('target', deployment['library'])):
        soname = d.parse(Path(library['path']).read_bytes())['soname']
        log = observation_root / ('loader-list-' + side) / 'stdout.log'
        loader_evidence[side] = {
            'log': d.snapshot(log), 'soname': soname,
            'matched': bool(soname and loader_matches(log.read_text(errors='replace'), soname, library)),
        }
    d.verify_snapshots([source_record['program'], source_record['library'],
                        deployment['program'], deployment['library'], target['object'], target['library']])
    project.build_record(source, spec, 'source')
    matches = all(row['matched'] for row in loader_evidence.values())
    return {
        'status': comparison['status'] if matches else 'inconclusive',
        'reasonCodes': comparison['reasonCodes'] if matches else ['L1_SUPPLEMENT_LOADED_LIBRARY_UNCONFIRMED'],
        'scope': 'declared-finite-cases-exact-process-output-and-exit',
        'canonicalInstructionCoverageStatus': 'not_measured',
        'deployment': deployment, 'loaderEvidence': loader_evidence, 'finiteComparison': comparison,
        'observations': d.snapshot(observation_root / 'observations.json'),
        'executionFiles': [d.snapshot(path) for path in sorted(observation_root.rglob('*')) if path.is_file()],
    }


def run_l2(request, attempt, work, candidate):
    descriptor = request.runtime_registry_template['validators']['L2']
    if descriptor['type'] != interface.VALIDATOR:
        raise ValueError('Supplement requires the original compiler-interface validator')
    variables = {'WORK_DIR': str(work), 'SOURCE_ROOT': request.source_root,
                 'TRANSLATED_REPORT': request.translated_report, 'ATTEMPT_ARCHIVE': request.attempt_archive,
                 'FINDING_ID': attempt['findingId'], 'ATTEMPT_ID': attempt['attemptArtifactId']}
    config = _replace(descriptor['config'], variables)
    translation = translation_artifact_from_dict(attempt['translationArtifact'])
    result = interface.factory(config)(level=ValidationLevel.L2, translation_artifact=translation)
    d.verify_snapshot(candidate)
    return {'status': result.status.value, 'evidenceIdentity': result.evidence_identity,
            'candidateInput': candidate, 'detail': json.loads(result.detail)}


def evaluate(path, output, expected):
    supplemental_ref, supplemental = frozen_input(path, L0_SUPPLEMENT, 'supplementIdentity')
    d.verify_snapshot(supplemental['tool'])
    strict_ref, batch = frozen_input(supplemental['strictBatch']['path'], BATCH, 'batchResultIdentity')
    if strict_ref != supplemental['strictBatch'] or supplemental['semanticApproval'] is not False:
        raise ValueError('Supplemental L0 evidence differs from its strict batch')
    strict_rows = index(batch['instances'], occurrence_key)
    contexts = index(batch['contexts'], lambda row: row['contextIdentity'])
    supplemental_rows = index(supplemental['candidates'], occurrence_key)
    profiles = Counter(row['supplement']['profile'] for row in supplemental_rows.values())
    if profiles != expected or any(row['supplement']['status'] != 'verified' for row in supplemental_rows.values()):
        raise ValueError('Expected verified supplemental L0 profile roster')
    output.mkdir()
    cache = {}
    rows = []
    for key, row in supplemental_rows.items():
        original_row = strict_rows[key]
        formal, original, root = checked_context(contexts[row['contextIdentity']], cache)
        attempt, layer, strict, layer_root = checked_attempt(original_row, formal, original, root)
        if row['strictL0'] != strict or row['fragmentId'] != original_row['fragmentId']:
            raise ValueError('Supplemental L0 candidate differs from the strict evaluation')
        acquired = d.read(formal['evaluation']['path'])
        request = load_evaluation_request(acquired['boundRequest']['path'])
        spec_path = root / 'project.json'
        l1_config = request.runtime_registry_template['validators']['L1']['config']
        if l1_config['specPath'] != str(spec_path) or l1_config.get('l1Policy') != POLICY:
            raise ValueError('Supplemental case profile mismatch')
        spec = project.check(spec_path)
        work = root / 'evaluation/evaluation'
        candidate = d.snapshot(work / 'candidate-staging' / request.target_relative_path)
        if candidate['digest'] != project.expected_input_digest(spec, 'target'):
            raise ValueError('Supplemental candidate input differs from the original translation')
        translation = translation_artifact_from_dict(attempt['translationArtifact'])
        target = target_build(row['supplement'], layer, layer_root, candidate, translation.identity)
        case_output = output / f'candidate-{len(rows)+1:02}'
        case_output.mkdir()
        source = program_artifact_from_dict(original['sourceProgramArtifact'])
        l1 = run_l1(spec, source, target, case_output)
        l2 = run_l2(request, attempt, work, candidate) if l1['status'] == 'verified' else {
            'status': 'not_run', 'reasonCodes': ['L1_SUPPLEMENT_NOT_VERIFIED']}
        project.check(spec_path)
        rows.append({k: row[k] for k in ('occurrenceIdentity', 'contextIdentity', 'fragmentId')}
                    | {'strictL0': strict, 'supplementalBuild': target, 'L1': l1, 'L2': l2})
    d.verify_snapshots([supplemental_ref, strict_ref])
    return d.seal({'schemaVersion': SCHEMA, 'supplementalL0': supplemental_ref,
                   'tool': d.snapshot(__file__), 'semanticApproval': False,
                   'layerStatusCounts': {level: dict(Counter(row[level]['status'] for row in rows))
                                         for level in ('L1', 'L2')},
                   'candidates': rows}, 'supplementIdentity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--supplement', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--expect-clang', type=int, required=True)
    parser.add_argument('--expect-gcc', type=int, required=True)
    args = parser.parse_args()
    expected = Counter({'clang-O0-none-baseline-warnings': args.expect_clang,
                        'gcc-existing-L0-submatrix': args.expect_gcc})
    if min(expected.values()) < 0 or not sum(expected.values()):
        parser.error('supply nonnegative profile counts and at least one candidate')
    try:
        with session():
            report = evaluate(args.supplement, args.output.resolve(), +expected)
        path = args.output / 'supplement-l1-l2.json'
        with path.open('x', encoding='utf-8') as stream:
            json.dump(report, stream, indent=2)
            stream.write('\n')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'GMP supplemental L1/L2 evidence error: {exc}', file=sys.stderr)
        return 2
    print(json.dumps(report['layerStatusCounts'], sort_keys=True))
    print(path.resolve())
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
