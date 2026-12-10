from collections import Counter
import json
from pathlib import Path
import shutil
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.project_acquisition import StageFailure

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    import batch_gmp_static as batch


def test_original_execution_comparator_uses_all_cases_on_bound_executables(tmp_path):
    gcc = shutil.which('gcc')
    if gcc is None:
        pytest.skip('GCC required')
    builds = {}
    for label, code in [('source', 0), ('target', 0)]:
        exe = tmp_path / label
        subprocess.run([gcc, '-x', 'c', '-', '-o', str(exe)],
                       input=f'#include <stdlib.h>\nint main(void) {{ return getenv("GMP_CHECK_RANDOMIZE") ? {code} : 2; }}',
                       text=True, check=True)
        ref = d.snapshot(exe)
        builds[label] = {k: ref for k in ('input', 'object', 'archive', 'map', 'executable')}
    qemu = tmp_path / 'qemu'
    qemu.write_text('#!/bin/sh\nshift 2\nexec "$@"\n')
    qemu.chmod(0o755)
    side = {'machine': 62, 'link': {'directory': str(tmp_path)}, 'env': {'PATH': '/usr/bin:/bin'}, 'refs': []}
    result = batch.program_observation((side, side), builds, batch.static_cases([42, 43]),
                                       d.snapshot(qemu), Path('/'), tmp_path / 'observations',
                                       15, 'fixture')
    assert result['status'] == 'verified'
    assert result['comparison']['validComparisonCaseIndices'] == [0, 1]
    assert result['canonicalInstructionCoverageStatus'] == 'not_measured'
    assert json.loads((tmp_path / 'execution-spec.json').read_text())['cases'][0]['arguments'] == []


def test_stage_failure_records_target_rejection_without_hiding_timeout(tmp_path):
    stage = tmp_path / 'target/compile'
    stage.mkdir(parents=True)
    execution = stage / 'execution.json'
    execution.write_text(json.dumps({'returnCode': 1, 'failureReason': None}))
    error = StageFailure(str(stage), 1)
    assert batch.build_failure(error, tmp_path)['status'] == 'failed'
    execution.write_text(json.dumps({'returnCode': 124, 'failureReason': 'TIMEOUT'}))
    assert batch.build_failure(error, tmp_path)['status'] == 'inconclusive'


@pytest.mark.parametrize('l1_status,route_status,l2_status,l3_status', [
    ('verified', 'inconclusive', 'verified', 'applicability_inconclusive'),
    ('verified', 'required', 'verified', 'inconclusive'),
    ('failed', 'required', 'not_run', 'not_run'),
    ('verified', 'outside_scope', 'verified', 'not_applicable'),
])
def test_static_interface_and_intent_keep_original_gates(monkeypatch, l1_status, route_status, l2_status, l3_status):
    def factory(config):
        assert l1_status == 'verified'
        assert config['findingId'] == 'finding:0:fragment'
        assert config['attemptId'] == 'attempt'
        return lambda **kwargs: SimpleNamespace(status=SimpleNamespace(value='verified'),
                                                evidence_identity='proof', detail='{}')

    monkeypatch.setattr(batch.interface, 'factory', factory)
    instance = {'fragmentId': 'fragment', 'instanceBindingIdentity': 'binding'}
    fid = 'finding:0:fragment'
    context = ({'binding': (0, {'fragment': {'id': 'fragment'}})},
               {fid: {'status': route_status}}, {fid: 'artifact'},
               {fid: SimpleNamespace(artifact_id='attempt')}, {})
    l2, l3 = batch.next_layers(instance, context, {'status': l1_status})
    assert l2['status'] == l2_status
    assert l3['status'] == l3_status


def test_batch_preserves_unscheduled_candidates_and_selects_static_only(tmp_path, monkeypatch):
    task = {'contextIdentity': 'ctx', 'bindingBundle': {}, 'instances': [
        {'occurrenceIdentity': 'i', 'route': 'static', 'qualifications': []},
        {'occurrenceIdentity': 'j', 'route': 'shared'}]}
    roster = {'campaign': {}, 'archiveOrigins': {}, 'staticCoverage': {},
              'readyCounts': {'static': 1}, 'contexts': [task]}
    progress = {'roster': {}, 'selectedRoute': 'static', 'contexts': []}
    origins = campaign = {'qualificationIdentity': 'q', 'contexts': [task]}
    monkeypatch.setattr(batch, 'frozen_input', lambda path, *_: ({}, roster if path == 'p' else progress))
    monkeypatch.setattr(batch, 'read_reference', lambda _, schema, key: origins if schema == batch.ORIGINS else campaign)
    monkeypatch.setattr(batch.d, 'snapshot', lambda path: {'path': str(path)})
    monkeypatch.setattr(batch.d, 'verify_snapshots', lambda refs: None)
    monkeypatch.setattr(batch, 'resolve_executable', lambda arg: arg)
    args = SimpleNamespace(roster='p', translation_progress='t', seed=[42], qemu='qemu',
                           runtime_prefix=tmp_path, timeout_seconds=30, output=tmp_path / 'out')
    _, result = batch.evaluate(args)
    assert result['candidateCount'] == 1
    assert result['contextStatusCounts'] == Counter(translation_not_scheduled=1)
    assert all(result['layerStatusCounts'][level] == {'not_run': 1} for level in batch.LEVELS)
