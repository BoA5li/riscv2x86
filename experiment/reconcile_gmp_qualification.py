#!/usr/bin/env python3
"""Reconcile GMP discovery, derived edit evidence and captured test plans."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from copy import deepcopy
import json
from pathlib import Path
import re
import subprocess
import sys

from qualify_gmp_instances import checked_roster, checked_receipt
from refine_gmp_expansion_tokens import acquire as refine_tokens, checked_statement
from diagnose_gmp_ambiguity import checked_reconciliation, replay_context

from riscv2x86_py import native_captured_deployment as deployment
from riscv2x86_py import native_project_corpus
from riscv2x86_py import native_project_evaluation as evaluation
from riscv2x86_py import project_native_binding as binding
from riscv2x86_py import project_native_input as native
from riscv2x86_py.native_external_providers import checked
from riscv2x86_py.project_acquisition import publish_checked
from riscv2x86_py.project_build_records import identity
from riscv2x86_py.project_compile_context import digest, read_content, validate
from riscv2x86_py.project_instance_eligibility import validated_batch
from riscv2x86_py.verification_inputs import input_boundary

QUALIFICATION = 'riscv2x86.gmp-instance-qualification.v1'
MARKER = re.compile(rb'[ \t]*#[ \t]*(?:line[ \t]+)?([0-9]+)[ \t]+("(?:[^"\\]|\\.)*")(?:[ \t]+[0-9]+)*[ \t]*\r?\n?')


def read(path):
    return json.loads(read_content(path))


def cpp_locations(raw, offsets, directory):
    """Map physical CPP offsets to line markers. CPP column is not source column."""
    locations = {}
    offsets = sorted(offsets)
    cursor, line, file = 0, 0, None
    for physical in raw.splitlines(keepends=True):
        stop = cursor + len(physical)
        directive = MARKER.fullmatch(physical)
        if directive:
            line = int(directive[1])
            name = json.loads(directive[2])
            file = None if name.startswith('<') else str((directory / name).resolve())
        else:
            for offset in offsets[bisect_right(offsets, cursor - 1):bisect_right(offsets, stop - 1)]:
                if file and line > 0:
                    locations[offset] = (file, line)
            line += 1
        cursor = stop
    return locations


def original_location(row):
    span = row['locationEvidence'].get('expansionTokenSlice')
    function = (row.get('enclosingFunction') or {}).get('name')
    if not span or not function:
        return None
    path = Path(span['file'])
    raw = read_content(path)
    start, end = span['beginOffset'], span['endOffset']
    if (native.bytes_identity(raw) != span['fileDigest'] or not 0 <= start < end <= len(raw)
            or native.bytes_identity(raw[start:end]) != span['sliceDigest']):
        raise ValueError('ORIGINAL_EXPANSION_BYTES_CHANGED')
    return str(path.resolve()), raw.count(b'\n', 0, start) + 1, function


def reconcile(rows, derived, functions, raw, directory):
    source_groups, derived_groups = defaultdict(list), defaultdict(list)
    offsets = [r['physicalAstRange'][0] for r in derived]
    locations = cpp_locations(raw, offsets, directory)
    owners = {tuple(f['astPath']): f['name'] for f in functions}
    source_keys = {}
    for row in rows:
        key = original_location(row)
        source_keys[row['occurrenceIdentity']] = key
        if key is not None:
            source_groups[key].append(row)
    for row in derived:
        location = locations.get(row['physicalAstRange'][0])
        owner = row.get('functionAstPath')
        function = owners.get(tuple(owner)) if owner is not None else None
        if location is not None and function:
            derived_groups[(*location, function)].append(row)

    results = []
    for row in rows:
        key = source_keys[row['occurrenceIdentity']]
        candidates = derived_groups.get(key, ())
        result = {'occurrenceIdentity': row['occurrenceIdentity'],
                  'contextIdentity': row['contextIdentity'], 'translationUnit': row['translationUnit'],
                  'sourceExpansion': {'file': key[0], 'line': key[1], 'function': key[2]}
                  if key is not None else None,
                  'originalLocationEvidence': row['locationEvidence'],
                  'mappingStatus': 'no_position_match', 'candidateBindingIdentities': [
                      r['instanceBindingIdentity'] for r in candidates],
                  'originalMacroEditAuthorized': False, 'translationEligibility': 'pending'}
        if key is None:
            result['mappingStatus'] = 'missing_original_expansion_location'
        elif len(source_groups[key]) > 1 or len(candidates) > 1:
            result['mappingStatus'] = 'ambiguous_position_match'
        elif candidates:
            candidate = candidates[0]
            result.update(mappingStatus='unique_position_match', derivedStatement=checked_statement(candidate, raw))
        results.append(result)
    return results


def select_context_evidence(paths, discovery, inventory, rows_by_context):
    selected = {}
    for path in paths:
        report = read(path)
        if (report.get('schemaVersion') != QUALIFICATION
                or report.get('discoveryIdentity') != discovery['discoveryIdentity']
                or report.get('eligibilityInventoryIdentity') != inventory['eligibilityInventoryIdentity']):
            raise ValueError(f'QUALIFICATION_REPORT_ROSTER_MISMATCH:{path}')
        by_context = defaultdict(set)
        for row in report['occurrences']:
            by_context[row['contextIdentity']].add(row['occurrenceIdentity'])
        expected = {key: {r['occurrenceIdentity'] for r in rows} for key, rows in rows_by_context.items()}
        ids = [row['contextIdentity'] for row in report['contexts']]
        if (by_context != expected or len(report['occurrences']) != inventory['occurrenceCount']
                or len(ids) != len(expected) or set(ids) != set(expected)):
            raise ValueError(f'QUALIFICATION_OCCURRENCE_CLOSURE_MISMATCH:{path}')
        for row in report['contexts']:
            context = row['contextIdentity']
            if row['occurrenceCount'] != len(expected[context]):
                raise ValueError(f'QUALIFICATION_CONTEXT_COUNT_MISMATCH:{context}')
            if row['status'] == 'native_derived_input_bound':
                chosen = (row['binding']['bundle'], row['binding']['bundleDigest'])
                if digest(chosen[0]) != chosen[1]:
                    raise ValueError(f'QUALIFICATION_BINDING_BUNDLE_CHANGED:{context}')
                selected[context] = chosen
    return selected


def test_entries(plan):
    source = {}
    for reference in plan['sourceRecords']:
        for action in evaluation.checked_source_actions(reference['path'], readonly=True):
            header = (action.get('observedOutput') or {}).get('elfHeader') or {}
            if (action['kind'] == 'link' and header.get('machine') == 243
                    and (plan['sourceEntryAction'] is None or
                         action['actionIdentity'] == plan['sourceEntryAction'])):
                link = deployment.captured_link(action)
                if executable(link, 243):
                    source[action['actionIdentity']] = link['originalOutput']
    target = read(Path(plan['targetPlan']['path']))
    checked(target, 'deploymentPlanIdentity')
    target_link = deployment.captured_link(target['entry']['action'])
    if (len(source) != 1 or target_link != target['entry'] or not executable(target_link, 62)):
        raise ValueError('CAPTURED_TEST_ENTRY_NOT_VERIFIED')
    action, output = next(iter(source.items()))
    return {'sourceEntryAction': action, 'sourceExecutable': output,
            'targetExecutable': target_link['originalOutput']}


def executable(link, machine):
    artifact = link['originalOutput']
    elf = deployment.parse(read_content(artifact['path']), readonly=True)
    return (elf['machine'] == machine and elf['elfType'] in (2, 3)
            and bool(elf['interpreter']) and not elf['soname'])


def configured_entries(path):
    result = defaultdict(list)
    problems = []
    if path is None:
        return result, problems
    manifest = read(path)
    if manifest.get('schemaVersion') != native_project_corpus.INPUT:
        raise ValueError('PROJECT_CORPUS_MANIFEST_REQUIRED')
    for row in manifest['contexts']:
        try:
            plan, reference = native_project_corpus.base_configuration(row['configuration'])
            bundle = read(Path(plan['bundle']['path']))
            binding.validate_artifacts(bundle, readonly=True)
            receipt = read(Path(bundle['nativeInputReceiptPath']))
            context = receipt['context']
            entry = {
                'configuration': reference, 'campaignPlanIdentity': plan['campaignPlanIdentity'],
                'sourceRecords': plan['sourceRecords'], 'targetPlan': plan['targetPlan'],
                'declaredCaseCount': len(plan['cases']),
            }
            try:
                entry['testEntries'] = test_entries(plan)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                entry['testEntryBlocker'] = str(exc)
            result[(context['contextIdentity'], receipt['analysisInputIdentity'])].append(entry)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            problems.append({'configuration': row.get('configuration'), 'detail': str(exc)})
    return result, problems


def analyze_context(rows, chosen, entries, build_actions):
    bundle_path, expected = chosen
    if digest(bundle_path) != expected:
        raise ValueError('QUALIFICATION_BINDING_BUNDLE_CHANGED')
    bundle = read(Path(bundle_path))
    bindings, contexts = binding.validate_artifacts(bundle, readonly=True)
    receipt = read(bundle['nativeInputReceiptPath'])
    context = receipt['context']
    if (context['contextIdentity'] != rows[0]['contextIdentity']
            or any(r['sourceDigest'] != context['sourceDigest'] or
                   r['translationUnit'] != context['sourcePath'] for r in rows)):
        raise ValueError('QUALIFICATION_CONTEXT_BINDING_MISMATCH')
    validate(context)
    artifacts = native.validate_artifacts(receipt, readonly=True)
    results = reconcile(rows, bindings['records'], contexts['functions'], artifacts['inputBytes'],
                        Path(context['workingDirectory']))
    action = build_actions.get(context['actionIdentity'])
    source_compile = bool(action and action == context['originalAction']
                          and action.get('exitStatusObserved') is True
                          and action.get('observedReturnCode') == 0)
    plans = entries.get((context['contextIdentity'], receipt['analysisInputIdentity']), [])
    result = {'sourceCompileActionIdentity': context['actionIdentity'],
              'sourceCompileCaptureConfirmed': source_compile,
              'matchingCapturedCampaigns': plans,
              'buildAndTestStatus': (
                  'source_compile_capture_unconfirmed' if not source_compile else
                  'matching_captured_test_entries' if any('testEntries' in plan for plan in plans) else
                  'matching_campaign_entry_unconfirmed' if plans else
                  'test_entry_or_target_build_plan_required'),
              'bindingBundle': str(bundle_path), 'bindingBundleDigest': expected,
              'derivedInputOccurrenceCount': len(bindings['records']),
              'analysisInputIdentity': receipt['analysisInputIdentity']}
    return result, results, (bindings['records'], artifacts['inputBytes'], context,
                             artifacts['stages']['native-expanded']['stdoutPath'],
                             artifacts['canonicalAst'])


def apply_replayed_mappings(rows, comparisons, replayed):
    owners = {}
    for row in rows:
        statement = row.get('derivedStatement')
        if statement is None:
            continue
        key = (row['contextIdentity'], statement['bindingIdentity'])
        if key in owners:
            raise ValueError('GMP_RECONCILIATION_DUPLICATE_BINDING')
        owners[key] = row['occurrenceIdentity']

    token_proposals = defaultdict(list)
    for row in rows:
        occurrence = row['occurrenceIdentity']
        trial = replayed.get(occurrence)
        if trial is None or trial['mappingStatus'] != 'unique_token_provenance_match':
            continue
        key = (row['contextIdentity'], trial['derivedStatement']['bindingIdentity'])
        token_proposals[key].append((row, trial))
    for key, proposals in token_proposals.items():
        if key in owners or len(proposals) != 1:
            for row, _ in proposals:
                row['tokenProvenanceBlocker'] = 'TOKEN_CONTEXT_MATCH_NOT_BIJECTIVE'
            continue
        (row, trial), = proposals
        row.pop('tokenProvenanceBlocker', None)
        row.pop('outerControlBlocker', None)
        row.update(trial)
        owners[key] = row['occurrenceIdentity']

    reverse = defaultdict(set)
    proposals = []
    for row in rows:
        if 'derivedStatement' in row:
            continue
        occurrence = row['occurrenceIdentity']
        context = row['contextIdentity']
        evidence = comparisons.get(occurrence)
        if evidence is None:
            for candidate in row.get('candidateBindingIdentities', ()):
                reverse[context, candidate].add(occurrence)
            continue

        pairs = evidence['pairs']
        identities = row['candidateBindingIdentities']
        if (evidence['contextIdentity'] != context or len(pairs) != len(identities)
                or {pair['bindingIdentity'] for pair in pairs} != set(identities)
                or len(identities) != len(set(identities))):
            raise ValueError('GMP_RECONCILIATION_PAIR_CLOSURE_MISMATCH')
        possible = [
            pair for pair in pairs
            if all(pair[k]['status'] != 'mismatch' for k in ('tokens', 'operands', 'compound'))
            and pair.get('outerControl', {}).get('status') != 'mismatch'
        ]
        for pair in possible:
            reverse[context, pair['bindingIdentity']].add(occurrence)
        if row.get('tokenProvenanceBlocker') != 'TOKEN_CONTEXT_MATCH_NOT_BIJECTIVE':
            continue
        if any(not pair['compatible'] or pair.get('outerControl', {}).get('status') != 'match'
               for pair in possible):
            row['outerControlBlocker'] = 'COMPETING_EVIDENCE_INCOMPLETE'
        elif len(possible) == 1:
            proposals.append((row, possible[0]))
        else:
            row['outerControlBlocker'] = 'OUTER_CONTROL_MATCH_NOT_UNIQUE'

    for row, pair in proposals:
        key = (row['contextIdentity'], pair['bindingIdentity'])
        if key in owners or len(reverse[key]) != 1:
            row['outerControlBlocker'] = 'OUTER_CONTROL_REVERSE_MATCH_NOT_UNIQUE'
            continue
        row.pop('outerControlBlocker', None)
        row.pop('tokenProvenanceBlocker', None)
        row.update(mappingStatus='unique_outer_control_match', derivedStatement=pair['derivedStatement'],
                   outerControlProvenance={
                       'frameIdentity': pair['outerControl']['frameIdentity'],
                       'frameRoles': pair['outerControl']['originalFrameRoles'],
                       'pairEvidenceIdentity': identity(comparisons[row['occurrenceIdentity']]['pairs']),
                       'candidateBindingCount': len(row['candidateBindingIdentities']),
                       'forwardMatchCount': 1, 'reverseMatchCount': 1,
                   })


def reconcile_saved(path, discovery_dir):
    with input_boundary():
        base, groups = checked_reconciliation(path, discovery_dir)
    ambiguous = defaultdict(list)
    for row in base['occurrences']:
        if row['mappingStatus'] == 'ambiguous_position_match':
            ambiguous[row['contextIdentity']].append(row)
    comparisons, replayed = {}, {}
    for item in base['contexts']:
        context = item['contextIdentity']
        if context not in ambiguous:
            continue
        print(f"Replaying context {context}", flush=True)
        with input_boundary():
            evidence, trial = replay_context(item, ambiguous[context],
                                             {row['occurrenceIdentity']: row for row in groups[context]})
        comparisons.update((row['occurrenceIdentity'], row) for row in evidence)
        replayed.update(trial)
    rows = deepcopy(base['occurrences'])
    apply_replayed_mappings(rows, comparisons, replayed)
    return dict(base, occurrences=rows, replayedFromReconciliationIdentity=base['reconciliationIdentity'],
                mappingStatusCounts=dict(Counter(row['mappingStatus'] for row in rows)))


def publish_report(output, body):
    body = {k: v for k, v in body.items() if k != 'reconciliationIdentity'}
    report = dict(body, reconciliationIdentity=identity(body))
    publish_checked(output, report, lambda path: checked_receipt(
        path, identity_key='reconciliationIdentity', schema=body['schemaVersion']))
    print(json.dumps({k: v for k, v in body.items() if k.endswith(('Count', 'Counts'))}))
    return 3


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--discovery-dir', type=Path, required=True)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--qualification', type=Path, action='append',
                        help='Full result followed by optional recovery reports')
    inputs.add_argument('--replay-reconciliation', type=Path,
                        help='Refine the checked roster using saved compiler evidence')
    parser.add_argument('--campaign-manifest', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--token-evidence-dir', type=Path,
                        help='Collect compiler token provenance only for ambiguous contexts')
    parser.add_argument('--token-timeout-seconds', type=int, default=120)
    args = parser.parse_args(argv)
    if args.token_timeout_seconds < 1:
        parser.error('Token timeout must be positive')
    if args.replay_reconciliation and (args.token_evidence_dir or args.campaign_manifest):
        parser.error('Saved reconciliation already specifies the evidence and campaign')
    try:
        root = args.discovery_dir.resolve(strict=True)
        if args.replay_reconciliation:
            return publish_report(args.output, reconcile_saved(args.replay_reconciliation, root))
        with input_boundary():
            discovery, inventory, groups = checked_roster(root)
            selected = select_context_evidence(args.qualification, discovery, inventory, groups)
        if args.token_evidence_dir:
            args.token_evidence_dir.mkdir()
        context_results, occurrence_results = [], []
        with validated_batch(inventory):
            with input_boundary():
                plan = read(Path(inventory['planPath']))
                if digest(plan['recordsPath']) != plan['recordsDigest']:
                    raise ValueError('DISCOVERY_BUILD_RECORDS_CHANGED')
                records = read(Path(plan['recordsPath']))
                if records['inventoryIdentity'] != discovery['buildInventoryIdentity']:
                    raise ValueError('DISCOVERY_BUILD_INVENTORY_MISMATCH')
                actions = {a['actionIdentity']: a for a in records['actions'] if a['kind'] == 'compile'}
                entries, campaign_errors = configured_entries(args.campaign_manifest)
            for index, (context, rows) in enumerate(sorted(groups.items()), 1):
                print(f'Checking context {index}/{len(groups)}', flush=True)
                summary = {'contextIdentity': context, 'occurrenceCount': len(rows)}
                error = None
                if context in selected:
                    try:
                        with input_boundary():
                            evidence, results, token_inputs = analyze_context(
                                rows, selected[context], entries, actions)
                        summary.update(evidence)
                    except (OSError, ValueError, KeyError, TypeError) as exc:
                        error = str(exc)
                if context not in selected or error is not None:
                    status = 'derived_evidence_missing' if error is None else 'evidence_error'
                    summary.update(buildAndTestStatus=status)
                    if error is not None:
                        summary['detail'] = error
                    results = [{'occurrenceIdentity': row['occurrenceIdentity'],
                                'contextIdentity': context, 'translationUnit': row['translationUnit'],
                                'mappingStatus': status, 'originalMacroEditAuthorized': False,
                                'translationEligibility': 'pending'}
                               for row in rows]
                if args.token_evidence_dir and any(
                        row['mappingStatus'] == 'ambiguous_position_match' for row in results):
                    token_output = (args.token_evidence_dir / f'context-{index:03}').absolute()
                    try:
                        reports = {(r['inspectionReportPath'], r['inspectionReportDigest']) for r in rows}
                        report_path, report_digest = reports.pop()
                        if reports:
                            raise ValueError('EXPANSION_TOKEN_DISCOVERY_REPORT_AMBIGUOUS')
                        derived, raw, compile_context, raw_path, derived_ast = token_inputs
                        trial = deepcopy(results)
                        print(f'Collecting token provenance for context {index}', flush=True)
                        evidence = refine_tokens(trial, derived, raw, compile_context, report_path,
                                                 report_digest, token_output, args.token_timeout_seconds,
                                                 derived_ast=derived_ast)
                        if (digest(raw_path) != native.bytes_identity(raw)
                                or digest(selected[context][0]) != selected[context][1]):
                            raise ValueError('EXPANSION_TOKEN_DERIVED_INPUT_CHANGED')
                        summary['tokenEvidence'] = evidence
                        results = trial
                    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
                        summary['tokenEvidence'] = {'artifactDirectory': str(token_output),
                                                    'blocker': str(exc)}
                context_results.append(summary)
                occurrence_results.extend(results)
        body = {
            'schemaVersion': 'riscv2x86.gmp-instance-reconciliation.v1',
            'discoveryIdentity': discovery['discoveryIdentity'],
            'eligibilityInventoryIdentity': inventory['eligibilityInventoryIdentity'],
            'derivedEvidenceContextCount': len(selected),
            'contextCount': len(context_results), 'occurrenceCount': len(occurrence_results),
            'mappingStatusCounts': dict(Counter(r['mappingStatus'] for r in occurrence_results)),
            'buildAndTestStatusCounts': dict(Counter(r['buildAndTestStatus'] for r in context_results)),
            'campaignConfigurationErrors': campaign_errors,
            'originalMacroEditAuthorizedCount': 0,
            'translationQualifiedOccurrenceCount': 0,
            'contexts': context_results, 'occurrences': occurrence_results,
        }
        return publish_report(args.output, body)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'GMP reconciliation error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
