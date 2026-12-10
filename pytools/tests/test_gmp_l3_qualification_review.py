import json
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from riscv2x86_py import native_captured_deployment as d

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    import review_gmp_l3_qualification as audit


def pin_json(tmp_path, name, body, identity=None):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(d.seal(body, identity) if identity else body))
    return d.snapshot(path)


@pytest.fixture
def archived_batch(tmp_path):
    source = tmp_path / 'input.i'
    source.write_text('source')
    staged = tmp_path / 'translation/candidate-staging/input.i'
    staged.parent.mkdir(parents=True)
    staged.write_text('target')
    bundle = pin_json(tmp_path, 'bundle.json', {'example': 'historical bundle'})
    candidate = {'occurrenceIdentity': 'occurrence', 'contextIdentity': 'ctx', 'route': 'static',
                 'instanceBindingIdentity': 'binding'}
    task = {'contextIdentity': 'ctx', 'bindingBundle': bundle, 'instances': [candidate]}
    roster = pin_json(tmp_path, 'roster.json', {'schemaVersion': audit.PLAN, 'contexts': [task],
                                                'readyCounts': {'static': 1}}, 'rosterIdentity')
    report = pin_json(tmp_path, 'translation/translated.json', {'findings': [{
        'fragment': {'id': 'fragment', 'rawAsmText': 'add a0, a1, a2'},
        'translationOutcome': 'emitted', 'physicalEditBinding': {'instanceBindingIdentity': 'binding'}}]})
    prepared = pin_json(tmp_path, 'prepared.json', {'schemaVersion': audit.original.PREPARED,
                                                   'bundle': bundle, 'source': d.snapshot(source)},
                        'originalInputIdentity')
    manifest = pin_json(tmp_path, 'translation/candidate-manifest.json',
                        {'manifestId': 'manifest', 'translatedReportDigest': report['digest'],
                         'edits': [{'relativePath': 'input.i', 'beforeFileDigest': d.digest(source),
                                                            'afterFileDigest': d.digest(staged)}]})
    translated = pin_json(tmp_path, 'translation/result.json',
                          {'schemaVersion': audit.original.TRANSLATED, 'input': prepared,
                           'report': report, 'candidateManifest': manifest,
                           'candidateManifestIdentity': 'manifest'}, 'originalTranslationIdentity')
    run = pin_json(tmp_path, 'run.json', {'schemaVersion': audit.RUN_SCHEMA, 'bundle': bundle,
                                        'input': prepared, 'translation': translated,
                                        'originalCandidateRouteComplete': True}, 'originalRunIdentity')
    record = audit.context_result(task, report, run, None)
    progress = pin_json(tmp_path, 'progress.json',
                        {'schemaVersion': audit.RUN, 'roster': roster, 'selectedRoute': 'static',
                         'contexts': [record]}, 'translationBatchIdentity')
    return roster, progress, staged


def prepare_review(tmp_path, inventory, choices):
    template = audit.template(inventory)
    review = template['reviews'][0]
    item = inventory['subjects'][0]
    review.update(reviewer='reviewer', boundary='the captured fragment and its declared conditions')
    evidence = [item['evidence']['source'], item['evidence']['report']]
    for dimension, decision in choices.items():
        review['dimensions'][dimension] = {'decision': decision, 'basis': 'checked against the stated scope',
                                          'evidence': evidence}
        if decision == 'required':
            review['dimensions'][dimension]['obligation'] = 'one property to validate in a later run'
    return pin_json(tmp_path, 'review.json', template)['path']


@pytest.mark.parametrize('choices,status,complete', [
    ({}, 'applicability_inconclusive', False),
    ({'cache_model': 'not_required'}, 'applicability_inconclusive', False),
    ({dimension: 'not_required' for dimension in audit.SUPPORTED}, 'not_applicable', True),
    ({'execution_mechanism': 'required'}, 'eligible', False),
])
def test_review_runs_on_sealed_files_without_translation_or_lower_layer_replay(
        tmp_path, archived_batch, choices, status, complete):
    roster, progress, _ = archived_batch
    inventory = audit.subjects(roster['path'], [progress['path']])
    path = pin_json(tmp_path, 'inventory.json', inventory)['path']
    review = prepare_review(tmp_path, inventory, choices)
    result = audit.assess(path, review)
    assert result['statusCountsByRoute'] == {'static': {status: 1}}
    assert result['candidates'][0]['reviewComplete'] is complete
    assert result['observationExecuted'] is False


def test_qualification_refuses_changed_target_or_unbound_review(tmp_path, archived_batch):
    roster, progress, staged = archived_batch
    inventory = audit.subjects(roster['path'], [progress['path']])
    path = pin_json(tmp_path, 'inventory.json', inventory)['path']
    review_path = Path(prepare_review(tmp_path, inventory, {'cache_model': 'required'}))
    payload = json.loads(review_path.read_text())
    payload['reviews'][0]['subjectIdentity'] = 'unbound'
    review_path.write_text(json.dumps(payload))
    with pytest.raises(ValueError, match='unknown L3 candidate'):
        audit.assess(path, review_path)
    staged.write_text('changed')
    with pytest.raises(ValueError, match='does not match the translation receipt'):
        audit.assess(path)


def test_explicit_review_cannot_erase_a_recorded_requirement(tmp_path, archived_batch):
    roster, progress, _ = archived_batch
    inventory = audit.subjects(roster['path'], [progress['path']])
    subject = inventory['subjects'][0]
    review_path = prepare_review(tmp_path, inventory, {'cache_model': 'not_required'})
    review = json.loads(Path(review_path).read_text())['reviews'][0]
    subject['recordedIntent'] = {'status': 'required', 'requiredProperties': [{'dimension': 'cache_model'}]}
    result = audit.classify(subject, review)
    assert result['reason'] == 'recorded_intent_conflicts_with_review'


@pytest.mark.parametrize('case', ['paired', 'one_side', 'wrong_target', 'required'])
def test_reachability_review_requires_paired_bound_artifacts(tmp_path, archived_batch, case):
    roster, progress, _ = archived_batch
    inventory = audit.subjects(roster['path'], [progress['path']])
    path = pin_json(tmp_path, 'inventory.json', inventory)['path']
    choices = {'cache_model': 'required'} if case == 'required' else {}
    review_path = Path(prepare_review(tmp_path, inventory, choices))
    payload = json.loads(review_path.read_text())
    review = payload['reviews'][0]
    subject = inventory['subjects'][0]
    review['reachability'] = {
        'decision': 'unreachable_in_both',
        **{side: {'basis': 'The captured condition is false', 'artifact': subject['evidence'][side]}
           for side in ('source', 'target')},
    }
    if case == 'one_side':
        del review['reachability']['target']
    if case == 'wrong_target':
        review['reachability']['target']['artifact'] = subject['evidence']['source']
    review_path.write_text(json.dumps(payload))
    if case in ('one_side', 'wrong_target'):
        with pytest.raises(ValueError, match='L3 reachability review'):
            audit.assess(path, review_path)
    else:
        result = audit.assess(path, review_path)['candidates'][0]
        assert result['reviewedReachability'] == review['reachability']
        if case == 'required':
            assert result['status'] == 'applicability_inconclusive'
            assert result['reason'] == 'reachability_conflicts_with_required_intent'
        else:
            assert result['status'] == 'not_applicable'
            assert result['reason'] == 'review_established_unreachable_in_both'
