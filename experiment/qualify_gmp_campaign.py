#!/usr/bin/env python3
"""Check reconciled GMP edit windows and locate reusable native build/test routes."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

from diagnose_gmp_ambiguity import checked_reconciliation
from qualify_gmp_instances import checked_receipt
from refine_gmp_expansion_tokens import checked_statement

from riscv2x86_py import native_captured_deployment as deployment
from riscv2x86_py import native_project_evaluation as evaluation
from riscv2x86_py import project_native_binding as binding
from riscv2x86_py import project_native_input as native
from riscv2x86_py.native_dependency_inventory import checked_records
from riscv2x86_py.project_acquisition import publish_checked
from riscv2x86_py.project_compile_context import digest, read_content
from riscv2x86_py.verification_inputs import input_boundary

SCHEMA = 'riscv2x86.gmp-campaign-qualification.v1'
MAPPED = {'unique_position_match', 'unique_token_provenance_match', 'unique_outer_control_match'}
EVIDENCE_ERRORS = (OSError, ValueError, KeyError, TypeError)


def source_capture(discovery_dir):
    discovery = deployment.read(discovery_dir / 'discovery.json')
    inventory = deployment.read(discovery_dir / 'eligibility.json')
    plan = deployment.read(inventory['planPath'])
    deployment.checked(plan, 'planIdentity')
    path = plan['recordsPath']
    if (plan['planIdentity'] != inventory['planIdentity'] or digest(path) != plan['recordsDigest']
            or deployment.read(path)['inventoryIdentity'] != discovery['buildInventoryIdentity']):
        raise ValueError('GMP_QUALIFICATION_DISCOVERY_BUILD_RECORDS_CHANGED')
    return path


def output_key(row):
    return row['resolvedPath'], row['digest']


def before(producer, consumer):
    finish = producer.get('observedInvocationInterval', {}).get('finish')
    start = consumer.get('observedInvocationInterval', {}).get('start')
    return type(finish) is int and type(start) is int and finish < start


def capture_side(library_paths, test_paths, machine, *, entry_diagnostics=None):
    actions, references, problems = {}, [], []
    library_actions, test_actions = set(), set()
    for paths, selected in ((library_paths, library_actions), (test_paths, test_actions)):
        for path in dict.fromkeys(paths):
            try:
                ref = deployment.snapshot(path)
                record = checked_records(path)
                deployment.verify_snapshot(ref)
                references.append(ref)
                for action in record['actions']:
                    key = action['actionIdentity']
                    actions[key] = action
                    selected.add(key)
            except EVIDENCE_ERRORS as exc:
                problems.append({'path': str(path), 'detail': str(exc)})

    producers, libraries, entries = defaultdict(list), [], defaultdict(list)
    for action in actions.values():
        if (action['kind'] == 'compile' and action.get('observedCompileInputs')
                and action.get('observedOutput') and action.get('exitStatusObserved') is True
                and type(action.get('observedReturnCode')) is int and action['observedReturnCode'] == 0
                and (action['observedOutput'].get('elfHeader') or {}).get('machine') == machine):
            producers[output_key(action['observedOutput'])].append(action)

    for ids, want_entry in ((library_actions, False), (test_actions, True)):
        for key in sorted(ids):
            action = actions[key]
            header = (action.get('observedOutput') or {}).get('elfHeader') or {}
            if action['kind'] != 'link' or header.get('machine') != machine:
                continue
            detail = None
            try:
                # Separate test-support libraries before parsing their driver commands.
                elf = deployment.parse(read_content(action['observedOutput']['path']), readonly=True)
                if elf['machine'] != machine:
                    raise ValueError('GMP_QUALIFICATION_LINK_ARCHITECTURE_CHANGED')
                if want_entry:
                    if elf['elfType'] not in (2, 3) or not elf['interpreter'] or elf['soname']:
                        continue
                    if entry_diagnostics is not None:
                        detail = {'actionIdentity': key, 'path': action['observedOutput']['path'],
                                  'needed': elf['needed']}
                        entry_diagnostics.append(detail)
                elif elf['elfType'] != 3 or elf['interpreter'] or not elf['soname']:
                    continue
                link = deployment.captured_link(action)
                if not want_entry:
                    libraries.append((link, elf['soname']))
                    continue
                if detail is not None:
                    detail['linkInputs'] = link['inputs']
                signature = []
                for row in link['inputs']:
                    matches = [p for p in producers[output_key(row)] if before(p, action)]
                    if len(matches) == 1:
                        observed = matches[0]['observedCompileInputs']
                        if digest(observed['sourcePath']) != observed['sourceDigest']:
                            raise ValueError('GMP_QUALIFICATION_TEST_SOURCE_CHANGED')
                        signature.append(observed['sourceDigest'])
                    elif Path(row['path']).suffix == '.o':
                        raise ValueError('GMP_QUALIFICATION_TEST_OBJECT_PRODUCER_UNCONFIRMED')
                if not signature:
                    raise ValueError('GMP_QUALIFICATION_TEST_SOURCE_EVIDENCE_REQUIRED')
                for row in link['inputs']:
                    entries[output_key(row)].append((link, signature))
            except EVIDENCE_ERRORS as exc:
                problems.append({'actionIdentity': key, 'detail': str(exc)})
                if detail is not None:
                    detail['blocker'] = str(exc)
    return actions, producers, libraries, entries, references, problems


def routes(side, source_digest, *, source_action=None, variant_of=None, blockers=None):
    _, producers, libraries, entries, _, _ = side
    result = []
    for library, soname in libraries:
        for obj in library['inputs']:
            matches = [p for p in producers[output_key(obj)]
                       if p['observedCompileInputs']['sourceDigest'] == source_digest
                       and before(p, library['action'])]
            if len(matches) != 1 or (source_action and matches[0]['actionIdentity'] != source_action):
                continue
            # Use the same source-context binding as the project evaluator.
            try:
                selected, compile_profile = evaluation.producer(
                    library, [p for group in producers.values() for p in group], source_digest,
                    required_action=source_action, variant_of=variant_of)
            except EVIDENCE_ERRORS as exc:
                if blockers is not None:
                    blockers.add(str(exc))
                continue
            if selected != obj or compile_profile['action'] != matches[0]:
                continue
            tests = [
                {'entryActionIdentity': entry['action']['actionIdentity'],
                 'entryOutput': entry['originalOutput'], 'orderedTestSourceDigests': signature}
                for entry, signature in entries[output_key(library['originalOutput'])]
                if before(library['action'], entry['action'])
            ]
            result.append({'libraryActionIdentity': library['action']['actionIdentity'],
                           'objectProducerActionIdentity': matches[0]['actionIdentity'],
                           'objectArgumentIndex': obj['argumentIndex'], 'object': obj,
                           'soname': soname, 'tests': tests})
    return result


def pair_routes(source, target):
    return [
        {'sourceLibraryActionIdentity': src['libraryActionIdentity'],
         'sourceEntryActionIdentity': src_test['entryActionIdentity'],
         'targetLibraryActionIdentity': dst['libraryActionIdentity'],
         'targetEntryActionIdentity': dst_test['entryActionIdentity'],
         'targetObjectProducerActionIdentity': dst['objectProducerActionIdentity'],
         'targetObjectArgumentIndex': dst['objectArgumentIndex']}
        for src in source for dst in target if src['soname'] == dst['soname']
        for src_test in src['tests'] for dst_test in dst['tests']
        if src_test['orderedTestSourceDigests'] == dst_test['orderedTestSourceDigests']
    ]


def inspect_edits(summary, rows):
    snapshot = deployment.snapshot(summary['bindingBundle'])
    if snapshot['digest'] != summary['bindingBundleDigest']:
        raise ValueError('GMP_QUALIFICATION_BINDING_BUNDLE_CHANGED')
    bundle = deployment.read(snapshot['path'])
    bindings, _ = binding.validate_artifacts(bundle, readonly=True)
    receipt = deployment.read(bundle['nativeInputReceiptPath'])
    context = receipt['context']
    if (summary['analysisInputIdentity'] != receipt['analysisInputIdentity']
            or context['contextIdentity'] != summary['contextIdentity']
            or any(row['translationUnit'] != context['sourcePath'] for row in rows)):
        raise ValueError('GMP_QUALIFICATION_CONTEXT_CHANGED')
    artifacts = native.validate_artifacts(receipt, readonly=True)
    by_id = {r['instanceBindingIdentity']: r for r in bindings['records']}
    statements, previous_end = {}, 0
    for row in sorted(rows, key=lambda r: r['derivedStatement']['byteRange']):
        claimed = row['derivedStatement']
        statement = checked_statement(by_id[claimed['bindingIdentity']], artifacts['inputBytes'])
        if statement != claimed or statement['byteRange'][0] < previous_end:
            raise ValueError('GMP_QUALIFICATION_EDIT_RANGE_MISMATCH_OR_OVERLAP')
        previous_end = statement['byteRange'][1]
        statements[row['occurrenceIdentity']] = statement
    details = {'bindingBundle': snapshot, 'analysisInputIdentity': receipt['analysisInputIdentity'],
               'compilerBoundStatementCount': len(by_id),
               'otherCompilerBoundStatementCount': len(by_id) - len(statements)}
    return context, statements, details


def qualify(args):
    with input_boundary():
        base, _ = checked_reconciliation(args.reconciliation, args.discovery_dir)
        source = capture_side([source_capture(args.discovery_dir)], args.source_test_records, 243)
        target = capture_side(args.target_library_records, args.target_test_records, 62)
    grouped = defaultdict(list)
    statuses = {}
    for row in base['occurrences']:
        if row['mappingStatus'] in MAPPED:
            grouped[row['contextIdentity']].append(row)
        else:
            statuses[row['occurrenceIdentity']] = {'status': 'reconciliation_evidence_required'}

    summaries = []
    for summary in base['contexts']:
        context_id = summary['contextIdentity']
        rows = grouped[context_id]
        report = {'contextIdentity': context_id, 'mappedOccurrenceCount': len(rows)}
        statements = {}
        if not rows:
            status = 'reconciliation_evidence_required'
        else:
            try:
                with input_boundary():
                    context, statements, details = inspect_edits(summary, rows)
                report.update(details)
                with input_boundary():
                    action = context['originalAction']
                    if (source[0].get(action['actionIdentity']) != action
                            or action.get('exitStatusObserved') is not True
                            or action.get('observedReturnCode') != 0):
                        raise ValueError('GMP_QUALIFICATION_SOURCE_COMPILE_ACTION_UNCONFIRMED')
                    src = routes(source, context['sourceDigest'], source_action=action['actionIdentity'])
                    variant_of = (src[0]['object'], action) if len(src) == 1 else None
                    target_blockers = set()
                    dst = routes(target, context['sourceDigest'], variant_of=variant_of, blockers=target_blockers)
                pairs = pair_routes(src, dst)
                report.update(sourceRoutes=src, targetRoutes=dst, pairedRouteCandidates=pairs,
                              targetObjectSelectionBlockers=sorted(target_blockers))
                if not src:
                    status = 'source_shared_library_object_route_required'
                elif not any(route['tests'] for route in src):
                    status = 'captured_source_test_entry_required'
                elif not dst:
                    status = 'target_shared_library_object_route_required'
                elif not pairs:
                    status = 'paired_captured_test_entry_required'
                else:
                    status = 'ready_for_original_translation_trial'
            except EVIDENCE_ERRORS as exc:
                status = 'qualification_evidence_error'
                report['detail'] = str(exc)
        for row in rows:
            occurrence = row['occurrenceIdentity']
            statement = statements.get(occurrence)
            statuses[occurrence] = {
                'status': status if not statement or statement['typedOperandContractsComplete']
                else 'typed_operand_contract_required',
                'checkedDerivedStatement': statement,
            }
        summaries.append(dict(report, status=status))

    with input_boundary():
        for side in (source, target):
            deployment.verify_snapshots(side[4])
    results = [
        {'occurrenceIdentity': row['occurrenceIdentity'], 'contextIdentity': row['contextIdentity'],
         'mappingStatus': row['mappingStatus'], 'originalMacroEditAuthorized': False,
         **statuses[row['occurrenceIdentity']]}
        for row in base['occurrences']
    ]
    counts = dict(Counter(r['status'] for r in results))
    return deployment.seal({
        'schemaVersion': SCHEMA, 'reconciliationIdentity': base['reconciliationIdentity'],
        'scope': 'compiler-bound-isolated-cpp-edit-and-captured-build-test-route-preflight',
        'captureReferences': {'source': source[4], 'target': target[4]},
        'captureProblems': {'source': source[5], 'target': target[5]},
        'contextCount': len(summaries), 'occurrenceCount': len(results),
        'checkedDerivedStatementCount': sum(bool(r.get('checkedDerivedStatement')) for r in results),
        'contextStatusCounts': dict(Counter(r['status'] for r in summaries)),
        'occurrenceStatusCounts': counts,
        'readyForOriginalTranslationTrialCount': counts.get('ready_for_original_translation_trial', 0),
        'originalMacroEditAuthorizedCount': 0,
        'translationPerformed': False, 'semanticApproval': False,
        'contexts': summaries, 'occurrences': results,
    }, 'qualificationIdentity')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('discovery-dir', 'reconciliation', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    for name in ('source-test-records', 'target-library-records', 'target-test-records'):
        parser.add_argument('--' + name, action='append', type=Path, default=[])
    args = parser.parse_args(argv)
    try:
        report = qualify(args)
        publish_checked(args.output, report, lambda path: checked_receipt(
            path, identity_key='qualificationIdentity', schema=SCHEMA))
        print(json.dumps({k: v for k, v in report.items() if k.endswith(('Count', 'Counts'))}))
        return 0
    except EVIDENCE_ERRORS as exc:
        print(f'GMP campaign qualification error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
