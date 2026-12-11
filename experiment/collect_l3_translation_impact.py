#!/usr/bin/env python3
"""Collect exact candidate edits and bounded source context for L3 impact review."""

import argparse
from collections import Counter
from functools import lru_cache
import json
from pathlib import Path
import re
import sys

from riscv2x86_py.candidate_materialization import load_candidate_artifact_manifest
from riscv2x86_py.l2_compiler_interface import _check_edit
from riscv2x86_py.physical_edit_binding import _check_binding
from riscv2x86_py.translation_attempt import load_translation_attempt_archive
import review_gmp_l3_qualification as audit

d = audit.d


def paired_requalification(prior, current):
    """Keep known contracts, and select the instances that need impact evidence."""
    old = audit.index(prior['candidates'], lambda row: row['subjectIdentity'])
    new = audit.index(current['candidates'], lambda row: row['subjectIdentity'])
    if old.keys() != new.keys() or prior['inventory'] != current['inventory']:
        raise ValueError('Qualification reports do not use the same frozen subjects')
    for key, row in new.items():
        previous = old[key]
        if any(row.get(field) != previous.get(field) for field in (
                'occurrenceIdentity', 'contextIdentity', 'route', 'fragmentId',
                'requiredDimensions', 'reviewedDimensions')):
            raise ValueError(f'Candidate or contract differs between qualification reports: {key}')
    return [row for row in new.values() if row['reason'] == 'translation_impact_review_required']


@lru_cache(maxsize=None)
def edit_inputs(run_path, manifest_path, report_path, source_path, target_path):
    run = d.read(run_path)
    d.checked(run, 'originalRunIdentity')
    translation = d.read(run['translation']['path'])
    d.checked(translation, 'originalTranslationIdentity')
    if (translation['candidateManifest']['path'] != manifest_path
            or translation['report']['path'] != report_path):
        raise ValueError('Translation receipt does not name the selected manifest and report')
    refs = [run['translation'], translation['attemptArchive']]
    d.verify_snapshots(refs)
    manifest = load_candidate_artifact_manifest(manifest_path)
    archive = load_translation_attempt_archive(translation['attemptArchive']['path'])
    if manifest.attempt_archive_id != archive.archive_id:
        raise ValueError('Candidate manifest and attempt archive differ')
    if manifest.translated_report_digest != translation['report']['digest']:
        raise ValueError('Candidate manifest and translated report differ')
    if Path(source_path).name != Path(target_path).name or Path(source_path).name != 'input.i':
        raise ValueError('Expected paired frozen preprocessed translation units')
    edits = [row for row in manifest.edits if row.relative_path == 'input.i']
    if not edits:
        raise ValueError('No materialized source edits are available')
    attempts = audit.index(archive.attempts, lambda row: row.artifact_id)
    _check_edit(manifest, attempts, edits[0], Path(source_path).parent, Path(target_path).parent)
    return (manifest, attempts, d.read(report_path), Path(source_path).read_bytes(), refs)


def source_window(source, begin, end, lines):
    first = source.count(b'\n', 0, begin)
    last = source.count(b'\n', 0, end)
    rows = source.decode('utf-8').split('\n')
    return [{'line': index + 1, 'text': rows[index]}
            for index in range(max(0, first - lines), min(len(rows), last + lines + 1))]


def output_name_mentions(window, outputs, last_edit_line):
    names = {name for row in outputs
             for name in re.findall(r'\b[A-Za-z_]\w*\b', row.get('exprText', ''))}
    return [{'line': row['line'], 'text': row['text'], 'matchingNames': sorted(hits)}
            for row in window if row['line'] > last_edit_line
            and (hits := names.intersection(re.findall(r'\b[A-Za-z_]\w*\b', row['text'])))]


def collect_candidate(subject, result, context_lines):
    evidence = subject['evidence']
    refs = [evidence[key] for key in ('translationRun', 'candidateManifest', 'report', 'source', 'target')]
    d.verify_snapshots(refs)
    manifest, attempts, report, source, input_refs = edit_inputs(*(ref['path'] for ref in refs))
    matches = [(n, finding) for n, finding in enumerate(report['findings'])
               if (finding.get('physicalEditBinding') or {}).get('instanceBindingIdentity')
               == subject['instanceBindingIdentity']]
    if len(matches) != 1:
        raise ValueError('Physical binding does not name exactly one finding')
    number, finding = matches[0]
    fragment = finding['fragment']
    if fragment['id'] != result['fragmentId']:
        raise ValueError('Impact review fragment identity differs')
    finding_id = f'finding:{number}:{fragment["id"]}'
    selected = [item for item in manifest.edits if item.finding_id == finding_id]
    if len(selected) != 1:
        raise ValueError('Expected exactly one materialized edit for the candidate')
    edit = selected[0]
    attempt = attempts[edit.attempt_artifact_id]
    begin, end = edit.begin_offset, edit.end_offset
    binding = finding['physicalEditBinding']
    _check_binding(binding)
    if (not edit.binding_complete or edit.relative_path != 'input.i'
            or attempt.fragment_id != fragment['id']
            or binding['physicalRange'] != [begin, end] or binding['source'] != evidence['source']):
        raise ValueError('Materialized edit differs from its physical instance binding')
    window = source_window(source, begin, end, context_lines)
    d.verify_snapshots([*refs, *input_refs])
    return {
        **{key: result[key] for key in ('subjectIdentity', 'occurrenceIdentity', 'contextIdentity',
                                       'route', 'fragmentId', 'requiredDimensions')},
        'enclosingFunction': fragment.get('enclosingFunction'),
        'contractEvidence': result['reviewedDimensions'],
        'status': 'exact_edit_verified_machine_impact_unassessed',
        'sourceStatement': source[begin:end].decode('utf-8'),
        'targetReplacement': attempt.candidate_replacement,
        'fragmentInterface': {key: fragment.get(key) for key in
                              ('rawAsmText', 'inputs', 'outputs', 'clobbers', 'isVolatile', 'gotoLabels')},
        'sourceContext': window,
        'lexicalOutputMentions': output_name_mentions(
            window, fragment.get('outputs', []), source.count(b'\n', 0, end) + 1),
        'edit': edit.to_dict(),
        'artifactEvidence': [*refs, *input_refs],
        'impactQuestions': [
            'Can changed output values reach an observed memory address or branch?',
            'Did the target replacement change register/flag constraints or introduce explicit memory effects?',
            'Do the paired built objects show changed spills or address/control dependencies at this edit?',
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--prior-qualification', required=True, type=Path)
    parser.add_argument('--qualification', required=True, type=Path)
    parser.add_argument('--context-lines', type=int, default=8)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        if not 0 <= args.context_lines <= 50:
            raise ValueError('Context lines must be between 0 and 50')
        inv_ref, inventory = audit.frozen_input(args.inventory, audit.INVENTORY, 'inventoryIdentity')
        old_ref, old = audit.frozen_input(
            args.prior_qualification, audit.RESULT, 'qualificationIdentity')
        new_ref, new = audit.frozen_input(args.qualification, audit.RESULT, 'qualificationIdentity')
        if new['inventory'] != inv_ref or new['policy'] != audit.QUALIFICATION_POLICY:
            raise ValueError('Expected an impact-policy qualification for this inventory')
        subjects = audit.index(inventory['subjects'], lambda row: row['subjectIdentity'])
        selected = paired_requalification(old, new)
        rows = []
        for item in selected:
            try:
                rows.append(collect_candidate(subjects[item['subjectIdentity']], item, args.context_lines))
            except (KeyError, ValueError, TypeError, OSError) as exc:
                rows.append({'subjectIdentity': item['subjectIdentity'], 'route': item['route'],
                             'contextIdentity': item['contextIdentity'],
                             'status': 'impact_input_evidence_unavailable', 'reason': str(exc)})
        d.verify_snapshots([inv_ref, old_ref, new_ref])
        summary = {'selected': len(selected),
                   'byStatus': dict(Counter(row['status'] for row in rows)),
                   'byFunction': dict(Counter(row['enclosingFunction'] for row in rows
                                              if row.get('enclosingFunction')))}
        audit.write(args.output, d.seal({
            'scope': 'physical_edit_and_lexical_context_only',
            'inventory': inv_ref, 'priorQualification': old_ref, 'qualification': new_ref,
            'qualificationModified': False, 'observationExecuted': False,
            'summary': summary, 'candidates': rows,
        }, 'impactEvidenceIdentity'))
        print(json.dumps(summary))
        print(args.output.resolve())
        return 0
    except (KeyError, ValueError, TypeError, OSError) as exc:
        print(f'L3 translation impact collection error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
