"""No new executions/approval cache; same results with less recursive work."""
from copy import deepcopy
import json
import os
from pathlib import Path
import pytest
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.project_acquisition import publish,read_published
from riscv2x86_py.verification_boundary import readonly_check
from riscv2x86_py.verification_inputs import input_node
from riscv2x86_py.verification_session import session
from .test_verification_session import receipt
from .test_native_project_campaign import campaign
from .test_native_project_diagnostic import diagnostic
from .test_phase225_project_corpus import roster


def test_published_state_and_direct_reference_changes_are_rejected(tmp_path):
    p=tmp_path/'progress.json';artifact=tmp_path/'result.json';artifact.write_text('{}')
    ref=d.snapshot(artifact);body={'status':'complete','result':ref};publish(p,body)
    value=read_published(p,body,[ref]);assert value==d.read(p)
    artifact.write_text('{"changed":true}')
    with pytest.raises(ValueError,match='DEPLOYMENT_INPUT_CHANGED'):read_published(p,body,[ref])
    with pytest.raises(ValueError,match='PUBLISHED_CHECKPOINT_CHANGED'):read_published(p,{'status':'running'})


def test_fresh_campaign_skips_recursive_history_and_resume_still_checks(campaign,monkeypatch):
    from riscv2x86_py import native_project_campaign as c
    root,plan,_,_,_,_=campaign
    original=c.check_progress;calls=[]
    def check(path):calls.append(str(path));return original(path)
    monkeypatch.setattr(c,'check_progress',check)
    value=c.execute(plan,root/'fast')
    assert not calls
    assert c.check_progress(root/'fast/progress.json')==value
    assert calls
    before=len(calls);assert c.resume_campaign(root/'fast')==value
    assert len(calls)>before


def test_fresh_corpus_does_not_run_its_independent_audit(roster,monkeypatch):
    from riscv2x86_py import native_project_corpus as c
    root,_,manifest,_,_,_=roster
    original=c.check;calls=[]
    def audit(path):calls.append(1);return original(path)
    monkeypatch.setattr(c,'check',audit)
    value=c.execute(manifest,root/'fast-corpus')
    assert not calls
    assert c.check(root/'fast-corpus/progress.json')==value


@pytest.mark.parametrize('budget,expected',[(256*1024*1024,1),(0,2)])
def test_native_input_leaf_checked_once_per_snapshot_not_per_ancestor(tmp_path,monkeypatch,budget,expected):
    from riscv2x86_py import project_native_input as native
    value=receipt(tmp_path);original=native._native_graph;calls=[]
    def graph(*args):calls.append(1);return original(*args)
    monkeypatch.setattr(native,'_native_graph',graph)
    @readonly_check
    def operation():
        a=native.validate_artifacts(value,readonly=True)
        a['stages']['native-expanded']['stage']='caller-owned-change'
        b=native.validate_artifacts(value,readonly=True)
        assert b['stages']['native-expanded']['stage']=='native-expanded'
        return b['canonicalAstIdentity']
    with session(budget) as active:
        first=operation();stats=active.profile()['inputNodeReuse']
    assert len(calls)==expected
    if budget:assert stats['native-input-artifacts.v1']['hits']==1
    assert operation()==first # a new boundary starts fresh
    assert len(calls)==expected+1


def test_leaf_hit_cannot_hide_changed_dependency_or_mutated_receipt(tmp_path):
    from riscv2x86_py import project_native_input as native
    value=receipt(tmp_path)
    @readonly_check
    def operation():
        native.validate_artifacts(value,readonly=True)
        Path(value['commands'][0]['stderrPath']).write_bytes(b'changed')
        native.validate_artifacts(value,readonly=True)
    with session(),pytest.raises(ValueError,match='INPUT_CONTENT_CHANGED'):operation()
    @readonly_check
    def changed_receipt():
        broken=deepcopy(value);broken['inventoryIdentity']='sha256:forged'
        native.validate_artifacts(broken,readonly=True)
    with pytest.raises(ValueError,match='RECEIPT_INVALID'):changed_receipt()


def test_environment_and_arguments_are_part_of_leaf_key(monkeypatch):
    calls=[]
    @input_node('test-leaf')
    def leaf(value,*,readonly):
        calls.append(1)
        if not value['valid']:raise ValueError('invalid')
        return {'environment':os.environ.get('PHASE234_TEST_ENV'),'mutable':[]}
    @readonly_check
    def operation():
        a=leaf({'valid':True},readonly=True);a['mutable'].append('caller')
        assert not leaf({'valid':True},readonly=True)['mutable']
        monkeypatch.setenv('PHASE234_TEST_ENV','new')
        assert leaf({'valid':True},readonly=True)['environment']=='new'
        for _ in range(2):
            with pytest.raises(ValueError):leaf({'valid':False},readonly=True)
    with session():operation()
    assert len(calls)==4 # one success per environment, failures never retained


@pytest.mark.parametrize('audit',[False,True])
def test_cli_runs_whole_corpus_audit_only_when_explicitly_requested(tmp_path,monkeypatch,capsys,audit):
    import importlib.util
    path=Path(__file__).resolve().parents[2]/'experiment/automate_native_project.py'
    spec=importlib.util.spec_from_file_location('phase234_cli',path)
    cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
    calls=[];value={'workflowAccounted':True,'scope':'fixture-accounting'}
    monkeypatch.setattr(cli.project_corpus,'execute',lambda *a,**k:dict(value))
    def check(path):calls.append(path);return dict(value)
    monkeypatch.setattr(cli.project_corpus,'check',check)
    arguments=['project-corpus','--manifest',str(tmp_path/'manifest.json'),'--output',str(tmp_path/'corpus')]
    if audit:arguments.append('--audit-results')
    assert cli.main(arguments)==1
    assert json.loads(capsys.readouterr().out)==value
    assert len(calls)==int(audit)
