#!/usr/bin/env python3
"""Explain unresolved GMP occurrence pairs using saved Phase246 evidence."""
import argparse
from collections import Counter, defaultdict
from copy import deepcopy
import json
from pathlib import Path
import sys

from qualify_gmp_instances import checked_roster, checked_receipt
from refine_gmp_expansion_tokens import asm_traces, checked_statement, resolve, source_coordinate
from gmp_asm_context_evidence import checked_original_paths, context_components, outer_control_components

from riscv2x86_py import project_native_binding as binding
from riscv2x86_py import project_native_input as native
from riscv2x86_py.c_preprocessing_tokens import tokens
from riscv2x86_py.project_acquisition import publish_checked
from riscv2x86_py.project_build_records import identity
from riscv2x86_py.project_compile_context import digest, read_content
from riscv2x86_py.verification_inputs import input_boundary

INPUT = 'riscv2x86.gmp-instance-reconciliation.v1'
OUTPUT = 'riscv2x86.gmp-instance-ambiguity-diagnostics.v1'


def checked_bytes(path, expected):
    raw = read_content(path)
    if native.bytes_identity(raw) != expected:
        raise ValueError(f'AMBIGUITY_DIAGNOSTIC_ARTIFACT_CHANGED:{path}')
    return raw


def first_difference(left, right, path=()):
    if type(left) != type(right):
        return {'path': list(path), 'kind': 'value_type', 'original': type(left).__name__,
                'derived': type(right).__name__}
    if isinstance(left, dict):
        for key in sorted(left.keys() | right.keys()):
            if key not in left or key not in right:
                return {'path': list((*path, key)), 'kind': 'missing_field',
                        'originalPresent': key in left, 'derivedPresent': key in right}
            difference = first_difference(left[key], right[key], (*path, key))
            if difference is not None:
                return difference
    elif isinstance(left, (list, tuple)):
        for i, (a, b) in enumerate(zip(left, right)):
            difference = first_difference(a, b, (*path, i))
            if difference is not None:
                return difference
        if len(left) != len(right):
            return {'path': list(path), 'kind': 'sequence_length',
                    'original': len(left), 'derived': len(right)}
    elif left != right:
        return {'path': list(path), 'kind': 'value', 'original': repr(left)[:160],
                'derived': repr(right)[:160]}
    return None


def component_diagnostics(ast, paths):
    return {paths[path]: (parts, errors)
            for path, parts, errors in context_components(ast, paths)}


def compare_pair(candidate, original, derived, raw, traces):
    start, end = candidate['physicalAstRange']
    result = {'bindingIdentity': candidate['instanceBindingIdentity'], 'physicalAstRange': [start, end]}
    if not 0 <= start < end <= len(raw):
        raise ValueError('AMBIGUITY_DIAGNOSTIC_ASM_RANGE_INVALID')
    try:
        spellings = tuple(tokens(raw[start:end].decode('utf-8')))
    except (ValueError, UnicodeError) as exc:
        result['tokens'] = {'status': 'unavailable', 'detail': str(exc)}
    else:
        matches = traces.count(spellings)
        result['tokens'] = {'status': ('match' if matches else 'mismatch' if traces else 'unavailable'),
                            'matchingTraceCount': matches}
        if traces and not matches:
            result['tokens']['firstTraceDifference'] = first_difference(traces[0], spellings)
    for name in ('operands', 'compound'):
        left, right = original.get(name), derived.get(name)
        if left is None or right is None:
            result[name] = {'status': 'unavailable', 'originalPresent': left is not None,
                            'derivedPresent': right is not None}
        else:
            difference = first_difference(left, right)
            result[name] = {'status': 'match' if difference is None else 'mismatch'}
            if difference is not None:
                result[name]['firstDifference'] = difference
    result['compatible'] = all(result[k]['status'] == 'match' for k in ('tokens', 'operands', 'compound'))
    return result



def context_identities(parts):
    return {key: (identity(value['operands']), identity(value['compound']))
            for key, (value, errors) in parts.items() if not errors}


def compare_outer(original, derived):
    left, right = original['frames'], derived['frames']
    result = {'originalFrameRoles': [[r['kind'], r['role']] for r in left],
              'derivedFrameRoles': [[r['kind'], r['role']] for r in right],
              'originalProblems': original['problems'], 'derivedProblems': derived['problems']}
    if original['problems'] or derived['problems'] or not (left and right):
        result['status'] = 'unavailable'
        return result
    difference = first_difference(left, right)
    result['status'] = 'match' if difference is None else 'mismatch'
    if difference is not None:
        result['firstDifference'] = difference
    return result



def outer_match_summary(row):
    statuses = [pair['outerControl']['status'] for pair in row['pairs'] if 'outerControl' in pair]
    if not statuses or 'unavailable' in statuses:
        return 'evidence_incomplete'
    count = statuses.count('match')
    return 'one_matching_pair' if count == 1 else 'multiple_matching_pairs' if count else 'no_matching_pair'


def replay_context(item, selected, original_records):
    evidence = item['tokenEvidence']
    receipt = evidence['originalAst']
    if evidence.get('blocker') or evidence['returnCode'] != 0 or receipt['returnCode'] != 0:
        raise ValueError('AMBIGUITY_DIAGNOSTIC_COMPILER_EVIDENCE_UNAVAILABLE')
    ast = json.loads(checked_bytes(receipt['path'], receipt['digest']))
    trace = checked_bytes(evidence['tokenTrace'], evidence['tokenTraceDigest']).decode('utf-8')
    bundle = json.loads(checked_bytes(item['bindingBundle'], item['bindingBundleDigest']))
    bindings, _ = binding.validate_artifacts(bundle, readonly=True)
    native_receipt = json.loads(checked_bytes(bundle['nativeInputReceiptPath'], bundle['nativeInputReceiptDigest']))
    artifacts = native.validate_artifacts(native_receipt, readonly=True)
    context = native_receipt['context']
    if (context['contextIdentity'] != item['contextIdentity']
            or native_receipt['analysisInputIdentity'] != item['analysisInputIdentity']):
        raise ValueError('AMBIGUITY_DIAGNOSTIC_CONTEXT_MISMATCH')
    records = [original_records[row['occurrenceIdentity']] for row in selected]
    references = {(row['inspectionReportPath'], row['inspectionReportDigest']) for row in records}
    if len(references) != 1 or any(row['contextIdentity'] != context['contextIdentity'] for row in records):
        raise ValueError('AMBIGUITY_DIAGNOSTIC_DISCOVERY_MISMATCH')
    path, expected = references.pop()
    report = json.loads(checked_bytes(path, expected))
    inspected, = (row for row in report['records'] if row['context'] == context)
    snapshot = inspected['inspection']['snapshot']
    manifest = snapshot['dependencyManifest']
    if receipt['command'] != manifest['compilerCommand']:
        raise ValueError('AMBIGUITY_DIAGNOSTIC_AST_COMMAND_MISMATCH')
    original_paths = checked_original_paths(ast, snapshot['asmActivationInventory'], context, manifest, selected)
    source = component_diagnostics(ast, original_paths)
    wanted = {key for row in selected for key in row['candidateBindingIdentities']}
    pool = {row['instanceBindingIdentity']: row for row in bindings['records']
            if row['instanceBindingIdentity'] in wanted}
    if set(pool) != wanted:
        raise ValueError('AMBIGUITY_DIAGNOSTIC_CANDIDATE_MISMATCH')
    target_paths = {tuple(r['astPath']): key for key, r in pool.items()}
    derived = component_diagnostics(artifacts['canonicalAst'], target_paths)
    if any(row.get('tokenProvenanceBlocker') == 'TOKEN_CONTEXT_MATCH_NOT_BIJECTIVE' for row in selected):
        source_outer = {original_paths[path]: info for path, info in outer_control_components(ast, original_paths)}
        target_outer = {target_paths[path]: info for path, info in
                        outer_control_components(artifacts['canonicalAst'], target_paths)}
    else:
        source_outer, target_outer = {}, {}
    replayed = deepcopy(selected)
    for row in replayed:
        row.pop('tokenProvenanceBlocker', None)
        row.pop('tokenMatchedBindingIdentities', None)
    resolve(replayed, bindings['records'], artifacts['inputBytes'], trace, Path(context['workingDirectory']),
            original_contexts=context_identities(source), derived_contexts=context_identities(derived))
    rechecked = {row['occurrenceIdentity']: row for row in replayed}
    keys = {}
    for row, record in zip(selected, records):
        locations = record['locationEvidence']
        if all(locations.get(k) for k in ('expansionTokenSlice', 'definitionSlice')):
            keys[row['occurrenceIdentity']] = (
                source_coordinate(locations['expansionTokenSlice']), source_coordinate(locations['definitionSlice']))
    traces = asm_traces(trace, Path(context['workingDirectory']), set(keys.values()))
    results = []
    for row in selected:
        occurrence = row['occurrenceIdentity']
        original, errors = source[occurrence]
        signatures = traces.get(keys.get(occurrence), [])
        pairs = []
        for key in row['candidateBindingIdentities']:
            target, target_errors = derived[key]
            pair = compare_pair(pool[key], original, target, artifacts['inputBytes'], signatures)
            pair['derivedAstProblems'] = target_errors
            if pair['compatible'] and row.get('tokenProvenanceBlocker') == 'TOKEN_CONTEXT_MATCH_NOT_BIJECTIVE':
                pair['outerControl'] = compare_outer(source_outer[occurrence], target_outer[key])
                if pair['outerControl']['status'] == 'match':
                    pair['outerControl']['frameIdentity'] = identity(source_outer[occurrence]['frames'])
                    pair['derivedStatement'] = checked_statement(pool[key], artifacts['inputBytes'])
            pairs.append(pair)
        results.append({'occurrenceIdentity': occurrence, 'contextIdentity': context['contextIdentity'],
                        'sourceExpansion': row.get('sourceExpansion'),
                        'phase246Blocker': row.get('tokenProvenanceBlocker'),
                        'recomputedMappingStatus': rechecked[occurrence]['mappingStatus'],
                        'recomputedBlocker': rechecked[occurrence].get('tokenProvenanceBlocker'),
                        'recomputedBindingIdentity': rechecked[occurrence].get('derivedStatement', {}).get('bindingIdentity'),
                        'locationTraceCount': len(signatures), 'distinctTraceCount': len(set(signatures)),
                        'originalAstProblems': errors, 'pairs': pairs})
    competing = Counter(pair['bindingIdentity'] for row in results for pair in row['pairs'] if pair['compatible'])
    for row in results:
        for pair in row['pairs']:
            pair['compatibleAmbiguousOccurrenceCount'] = competing[pair['bindingIdentity']]
    return results, rechecked


def checked_reconciliation(path, discovery_dir):
    reconciliation = checked_receipt(path, identity_key='reconciliationIdentity', schema=INPUT)
    discovery, eligibility, groups = checked_roster(discovery_dir)
    if (reconciliation['discoveryIdentity'] != discovery['discoveryIdentity']
            or reconciliation['eligibilityInventoryIdentity'] != eligibility['eligibilityInventoryIdentity']):
        raise ValueError('AMBIGUITY_DIAGNOSTIC_ROSTER_MISMATCH')
    expected = {(row['contextIdentity'], row['occurrenceIdentity']) for row in eligibility['records']}
    rows = reconciliation['occurrences']
    if len(rows) != len(expected) or {(r['contextIdentity'], r['occurrenceIdentity']) for r in rows} != expected:
        raise ValueError('AMBIGUITY_DIAGNOSTIC_OCCURRENCE_CLOSURE_MISMATCH')
    contexts = reconciliation['contexts']
    if (len(contexts) != len(groups) or {r['contextIdentity']: r['occurrenceCount'] for r in contexts}
            != {key: len(rows) for key, rows in groups.items()}):
        raise ValueError('AMBIGUITY_DIAGNOSTIC_CONTEXT_CLOSURE_MISMATCH')
    return reconciliation, groups


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--discovery-dir', type=Path, required=True)
    parser.add_argument('--reconciliation', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        with input_boundary():
            reconciliation, groups = checked_reconciliation(args.reconciliation, args.discovery_dir)
        blocked = defaultdict(list)
        context_reports = {row['contextIdentity']: row for row in reconciliation['contexts']}
        for row in reconciliation['occurrences']:
            if row['mappingStatus'] == 'ambiguous_position_match':
                blocked[row['contextIdentity']].append(row)
        contexts = []
        diagnosed = []
        for context, selected in sorted(blocked.items()):
            try:
                with input_boundary():
                    results, _ = replay_context(context_reports[context], selected,
                                                {r['occurrenceIdentity']: r for r in groups[context]})
            except (ValueError, KeyError, OSError, TypeError, UnicodeError) as exc:
                contexts.append({'contextIdentity': context, 'occurrenceCount': len(selected),
                                 'blocker': str(exc)})
                continue
            contexts.append({'contextIdentity': context, 'occurrenceCount': len(selected)})
            diagnosed.extend(results)
        body = {'schemaVersion': OUTPUT, 'scope': 'offline-diagnostics-only',
                'reconciliationIdentity': reconciliation['reconciliationIdentity'],
                'selectedContextCount': len(blocked),
                'selectedOccurrenceCount': sum(map(len, blocked.values())),
                'diagnosedOccurrenceCount': len(diagnosed),
                'contextBlockerCounts': dict(Counter(r['blocker'] for r in contexts if 'blocker' in r)),
                'originalAstProblemCounts': dict(Counter(problem['reason'] for r in diagnosed
                    for problem in r['originalAstProblems'])),
                'derivedAstProblemCounts': dict(Counter(reason for _, reason in {
                    (p['bindingIdentity'], problem['reason']) for r in diagnosed for p in r['pairs']
                    for problem in p['derivedAstProblems']})),
                'recomputedMappingStatusCounts': dict(Counter(
                    r['recomputedMappingStatus'] for r in diagnosed)),
                'outerControlPairStatusCounts': dict(Counter(
                    p['outerControl']['status'] for r in diagnosed for p in r['pairs'] if 'outerControl' in p)),
                'outerControlOccurrenceStatusCounts': dict(Counter(
                    outer_match_summary(r) for r in diagnosed
                    if r['phase246Blocker'] == 'TOKEN_CONTEXT_MATCH_NOT_BIJECTIVE')),
                'pairStatusCounts': dict(Counter(
                    '/'.join(p[key]['status'] for key in ('tokens', 'operands', 'compound'))
                    for r in diagnosed for p in r['pairs'])),
                'contexts': contexts, 'occurrences': diagnosed}
        report = dict(body, diagnosticsIdentity=identity(body))
        publish_checked(args.output, report, lambda path: checked_receipt(
            path, identity_key='diagnosticsIdentity', schema=OUTPUT))
        print(json.dumps({key: value for key, value in body.items() if key.endswith(('Count', 'Counts'))}))
        return 0 if len(diagnosed) == body['selectedOccurrenceCount'] else 3
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'GMP ambiguity diagnostics error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
