#!/usr/bin/env python3
"""Collect function-level machine evidence for archived L3 translation edits."""

import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from types import SimpleNamespace

import batch_gmp_shared as shared
import batch_gmp_static as static
import evaluate_gmp_shared as formal
from prepare_gmp_evaluation import RUN, frozen_input, index
import review_gmp_l3_qualification as audit
from riscv2x86_py import native_original_evaluation, native_project_evaluation as project
from riscv2x86_py.candidate_materialization import load_candidate_artifact_manifest
from riscv2x86_py.evaluation import EVALUATION_RESULT_SCHEMA
from riscv2x86_py.native_captured_deployment import checked, parse
from riscv2x86_py.program_machine_inventory import _select_symbol

d = audit.d
SIDES = ('source', 'target')
MACHINES = {'source': 243, 'target': 62}
KEYS = ('contextIdentity', 'occurrenceIdentity', 'fragmentId')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_ref(ref):
    d.verify_snapshot(ref)
    result = d.read(ref['path'])
    d.verify_snapshot(ref)
    return result


def batch_index(path, schema):
    ref, batch = frozen_input(path, schema, 'batchResultIdentity')
    progress_ref = (batch['translationProgress'] if schema == shared.SCHEMA
                    else batch['settings']['translationProgress'])
    current, progress = frozen_input(progress_ref['path'], RUN, 'translationBatchIdentity')
    require(current == progress_ref and progress['roster'] == batch['settings']['roster'],
            'Batch translation or roster differs')
    return (ref, batch, index(batch['contexts'], lambda row: row['contextIdentity']),
            index(progress['contexts'], lambda row: row['task']['contextIdentity']))


def same_instance(rows, item):
    require(sum(all(row.get(key) == item[key] for key in KEYS) and
                row.get('translationOutcome') == 'emitted' for row in rows) == 1,
            'Build evidence does not name exactly one emitted instance')


@lru_cache(maxsize=None)
def shared_builds(_evidence_identity, project_path, source, target):
    # Reuse the historical reader for the command, compiler profile and link binding.
    spec = d.read(project_path)
    checked(spec, 'projectEvaluationIdentity')
    require(spec['schemaVersion'] == project.SCHEMA, 'Shared project schema mismatch')
    return {side: project.build_record(
        SimpleNamespace(artifact_path=path, artifact_digest=digest), spec, side)
        for side, (path, digest) in zip(SIDES, (source, target))}


def shared_pair(batch, row, translation, item, original):
    checkpoint = read_ref(row['checkpoint'])
    checked(checkpoint, 'batchContextIdentity')
    require(checkpoint['schemaVersion'] == shared.RECORD
            and checkpoint['settings'] == batch['settings']
            and checkpoint['contextIdentity'] == item['contextIdentity']
            and checkpoint['translationIdentity'] == translation['contextResultIdentity']
            and checkpoint['failure'] is None, 'Shared checkpoint differs')
    result = read_ref(checkpoint['formal'])
    checked(result, 'sharedResultIdentity')
    require(result['schemaVersion'] == formal.SCHEMA
            and result['roster'] == batch['settings']['roster']
            and result['translationProgress'] == batch['translationProgress'],
            'Shared result differs from batch')
    same_instance(result['instances'], item)
    evaluation = read_ref(result['evaluation'])
    checked(evaluation, 'originalEvaluationIdentity')
    require(evaluation['schemaVersion'] == native_original_evaluation.SCHEMA
            and evaluation['inputs']['run'] == original, 'Shared evaluation uses a different translation run')
    evaluated = read_ref(evaluation['evaluationResult'])
    require(evaluated['schemaVersion'] == EVALUATION_RESULT_SCHEMA, 'Unexpected evaluation result')
    evaluation_files = index(evaluation['evaluationFiles'], lambda entry: entry['path'])
    spec_ref = d.snapshot(Path(checkpoint['formal']['path']).parent / 'project.json')
    spec = read_ref(spec_ref)
    require(spec['run'] == original, 'Shared project uses a different translation run')
    refs = [row['checkpoint'], checkpoint['formal'], result['evaluation'],
            evaluation['evaluationResult'], spec_ref]
    inputs = []
    for side in SIDES:
        artifact = evaluated[side + 'ProgramArtifact']
        require(isinstance(artifact, dict), 'Shared evaluation program artifact unavailable')
        path = Path(artifact['artifact_path'])
        root = path.with_name(path.name + '.project')
        tracked = [evaluation_files[str(root / 'result.json')], evaluation_files[str(path)]]
        tracked += [evaluation_files[str(root / stage / 'execution.json')]
                    for stage in ('compile', 'library', 'entry')]
        receipt = read_ref(tracked[0])
        for key in ('object', 'library'):
            tracked_ref = evaluation_files[receipt[key]['path']]
            require(tracked_ref == receipt[key], 'Project build artifact differs from evaluation inventory')
            tracked.append(tracked_ref)
        refs.extend(tracked)
        inputs.append((str(path), artifact['artifact_digest']))
    d.verify_snapshots(refs)
    builds = shared_builds(d.identity(refs), spec_ref['path'], *inputs)
    return builds, refs


def compile_record(build, ref):
    record = read_ref(ref)
    args = record['arguments']
    require(record['returnCode'] == 0 and record['failureReason'] is None
            and args[-4:] == ['-c', build['input']['path'], '-o', build['object']['path']],
            'Compile invocation does not bind input and object')


def static_pair(row, item):
    same_instance(row['instances'], item)
    builds = row['builds']
    require(row['L0']['status'] == 'verified' and row['L0']['evidenceIdentity'] == d.identity(builds),
            'Static build was not verified under the recorded configuration')
    refs = []
    for side in SIDES:
        build = builds[side]
        require(item['enclosingFunction'] in build['attributedFunctions'],
                'Static linker did not attribute this function to the rebuilt member')
        compile_record(build, build['buildCommands'][0])
        refs.extend(build['buildCommands'])
        refs.extend(build[key] for key in ('archive', 'map', 'executable'))
    return builds, refs


def executable_range(raw, symbol):
    """Read the executable section in the already validated ELF container."""
    offset = struct.unpack_from('<Q', raw, 40)[0]
    stride, count, names_index = struct.unpack_from('<HHH', raw, 58)
    sections = [struct.unpack_from('<IIQQQQIIQQ', raw, offset + i * stride)
                for i in range(count)]
    index = symbol['sectionIndex']
    require(0 < index < count, 'Function has no file-backed ELF section')
    names = sections[names_index]
    table = raw[names[4]:names[4] + names[5]]
    section_names = [table[row[0]:table.index(b'\0', row[0])] for row in sections]
    name = section_names[index]
    require(bool(name) and section_names.count(name) == 1,
            'Executable section name absent or ambiguous')
    _, kind, flags, base, start, size, *_ = sections[index]
    address, extent = symbol['value'], symbol['size']
    position = start + address - base
    require(kind == 1 and flags & 4 and 0 <= address - base <= size - extent
            and 0 <= position <= len(raw) - extent, 'Function range not in executable section')
    return name.decode('utf-8'), raw[position:position + extent]


def verify_instruction_bytes(output, machine, address, code):
    # GNU objdump prints memory-order octets on x86 and little-endian
    # instruction parcels as hex integers on RV64. Relocation rows carry no bytes.
    pattern = re.compile(r'^\s*([0-9a-fA-F]+):[ \t]+([0-9a-fA-F]+(?: +[0-9a-fA-F]+)*)[ \t]*\t')
    covered = bytearray()
    for line in output.splitlines():
        match = pattern.match(line)
        if match is None:
            continue
        tokens = match[2].split()
        if machine == 62:
            require(all(len(token) == 2 for token in tokens), 'Invalid x86 instruction byte column')
            data = bytes.fromhex(match[2])
        else:
            require(all(len(token) in (2, 4, 8) for token in tokens), 'Invalid RV64 instruction byte column')
            data = b''.join(bytes.fromhex(token)[::-1] for token in tokens)
        require(int(match[1], 16) == address + len(covered), 'Disassembly instruction coverage is discontinuous')
        covered.extend(data)
    require(covered == code and bool(covered), 'Disassembly bytes do not cover the selected function')


@lru_cache(maxsize=None)
def disassemble(ref_key, tool_key, symbol, machine, timeout):
    ref, tool = dict(ref_key), dict(tool_key)
    current, raw = d.snapshot_content(ref['path'])
    require(current == ref, 'Machine object snapshot differs')
    elf = parse(raw, readonly=True)
    require(elf['machine'] == machine and elf['elfType'] == 1,
            'Expected a relocatable ELF object matching the requested side')
    selected = _select_symbol(raw, elf, symbol, None)
    require(selected['size'] <= 65536, 'Function exceeds the evidence collection budget')
    name, code = executable_range(raw.raw, selected)
    address = selected['value']
    d.verify_snapshot(tool)
    argv = [tool['path'], '-d', '-r', '-w', '-z', '-j', name,
            '--start-address=' + hex(address), '--stop-address=' + hex(address + len(code)), ref['path']]
    proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, env={'LC_ALL': 'C'}, check=False)
    d.verify_snapshots([ref, tool])
    stderr = proc.stderr.decode('utf-8', errors='replace')
    require(proc.returncode == 0, f'objdump exited {proc.returncode}: {stderr[:1000].strip()}')
    require(len(proc.stdout) <= 2 * 1024 * 1024 and len(proc.stderr) <= 65536,
            'Disassembler output budget exceeded')
    output = proc.stdout.decode('utf-8')
    sections = re.findall(r'^Disassembly of section (.*):$', output, re.MULTILINE)
    require(sections == [name], 'Disassembler emitted an unexpected section')
    verify_instruction_bytes(output, machine, address, code)
    return {'object': ref, 'tool': tool, 'machine': machine, 'symbol': dict(selected),
            'section': name, 'addressRange': [address, address + len(code)],
            'arguments': argv, 'stderr': stderr, 'disassembly': output}


@lru_cache(maxsize=None)
def unit_edits(manifest_path):
    return [edit.to_dict() for edit in load_candidate_artifact_manifest(manifest_path).edits
            if edit.relative_path == 'input.i']


def collect(item, batches, tools, timeout):
    require(item['status'] == 'exact_edit_verified_machine_impact_unassessed',
            'Archived exact edit is unavailable')
    symbol = item['enclosingFunction']
    require(isinstance(symbol, str) and bool(symbol), 'Enclosing function unavailable')
    exact = item['artifactEvidence']
    d.verify_snapshots(exact)
    original, manifest, report, source, target = exact[:5]
    batch_ref, batch, contexts, translations = batches[item['route']]
    row = contexts[item['contextIdentity']]
    translation = translations[item['contextIdentity']]
    checked(translation, 'contextResultIdentity')
    require(translation['originalRun'] == original and translation['translatedReport'] == report,
            'Evaluation translation differs from the archived edit')
    if item['route'] == 'static':
        builds, refs = static_pair(row, item)
    else:
        builds, refs = shared_pair(batch, row, translation, item, original)
    edits = unit_edits(manifest['path'])
    require(item['edit'] in edits, 'Archived edit is absent from the unit manifest')
    sides = {}
    for side, expected in zip(SIDES, (source, target)):
        build = builds[side]
        digest_field = 'beforeFileDigest' if side == 'source' else 'afterFileDigest'
        require(build['input']['digest'] == expected['digest'] == item['edit'][digest_field],
                'Rebuilt input digest differs from archived edit input: ' + side)
        try:
            evidence = disassemble(tuple(build['object'].items()), tuple(tools[side].items()),
                                   symbol, MACHINES[side], timeout)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise ValueError(f'{side} {build["object"]["path"]}: {exc}') from exc
        sides[side] = {**evidence, 'input': build['input'],
                       'linkedArtifact': build['library' if item['route'] == 'shared' else 'executable']}
    for side in sides.values():
        refs.extend(side[key] for key in ('input', 'object', 'linkedArtifact', 'tool'))
    d.verify_snapshots([batch_ref, *exact, *refs])
    return {'buildEvidence': [batch_ref, *refs], 'translationManifest': manifest,
            'unitEditCount': len(edits), 'unitEditAttemptIds': [edit['attemptArtifactId'] for edit in edits],
            'attributionScope': 'paired_function_with_unit_edits', 'sides': sides}


def collect_report(impact, batches, tools, timeout):
    require(impact['scope'] == 'physical_edit_and_lexical_context_only'
            and impact['observationExecuted'] is False
            and impact['qualificationModified'] is False, 'Unexpected impact input scope')
    qualification = read_ref(impact['qualification'])
    checked(qualification, 'qualificationIdentity')
    require(qualification['policy'] == audit.QUALIFICATION_POLICY
            and qualification['inventory'] == impact['inventory'], 'Impact qualification differs')
    candidates = index(impact['candidates'], lambda row: row['subjectIdentity'])
    expected = {row['subjectIdentity']: row for row in qualification['candidates']
                if row['reason'] == 'translation_impact_review_required'}
    require(candidates.keys() == expected.keys(), 'Impact report omits or adds selected subjects')
    groups = {}
    results = []
    for key, candidate in candidates.items():
        requested = expected[key]
        fields = (*KEYS, 'route', 'requiredDimensions')
        row = {'subjectIdentity': key, **{k: requested[k] for k in fields}}
        try:
            require(all(candidate[k] == requested[k] for k in fields), 'Impact candidate differs from qualification')
            evidence = collect(candidate, batches, tools, timeout)
            group_id = d.identity({'route': row['route'], 'contextIdentity': row['contextIdentity'],
                                   'enclosingFunction': candidate['enclosingFunction'], 'evidence': evidence})
            group = groups.setdefault(group_id, {
                'groupIdentity': group_id, 'enclosingFunction': candidate['enclosingFunction'],
                'route': row['route'], 'contextIdentity': row['contextIdentity'],
                'subjectIdentities': [], **evidence})
            group['subjectIdentities'].append(key)
            row.update(status='paired_function_machine_evidence_collected',
                       groupIdentity=group_id, edit=candidate['edit'])
        except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
            row.update(status='machine_evidence_unavailable', reason=str(exc))
        results.append(row)
    return results, list(groups.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('impact', 'shared-batch', 'static-batch', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--source-objdump', default='riscv64-linux-gnu-objdump')
    parser.add_argument('--target-objdump', default='objdump')
    parser.add_argument('--timeout-seconds', type=int, default=30)
    args = parser.parse_args()
    try:
        require(args.timeout_seconds > 0, 'Expected a positive subprocess timeout')
        impact_ref = d.snapshot(args.impact)
        impact = read_ref(impact_ref)
        checked(impact, 'impactEvidenceIdentity')
        batches = {'shared': batch_index(args.shared_batch, shared.SCHEMA),
                   'static': batch_index(args.static_batch, static.SCHEMA)}
        tools = {}
        for side in SIDES:
            path = shutil.which(getattr(args, side + '_objdump'))
            require(path is not None, 'Disassembler not found: ' + side)
            tools[side] = d.snapshot(path)
        rows, groups = collect_report(impact, batches, tools, args.timeout_seconds)
        summary = {'selected': len(rows), 'functionGroups': len(groups),
                   'byRoute': {route: dict(Counter(row['status'] for row in rows if row['route'] == route))
                               for route in batches}}
        d.verify_snapshots([impact_ref, impact['qualification'], *(item[0] for item in batches.values())])
        audit.write(args.output, d.seal({
            'schemaVersion': 'riscv2x86.l3-machine-impact-evidence.v1',
            'impactEvidence': impact_ref,
            'batches': {route: item[0] for route, item in batches.items()},
            'qualificationModified': False, 'observationExecuted': False,
            'summary': summary, 'candidates': rows, 'functionGroups': groups,
        }, 'machineImpactEvidenceIdentity'))
        print(json.dumps(summary))
        for row in rows:
            if row['status'] == 'machine_evidence_unavailable':
                print(f"{row['route']} {row['fragmentId']} {row['reason']}")
        print(args.output.resolve())
        return 0 if all(row.get('groupIdentity') for row in rows) else 3
    except (KeyError, OSError, TypeError, ValueError) as exc:
        print(f'L3 machine evidence collection error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
