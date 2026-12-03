"""Phase236 preserves independent readback while reducing recursive work."""
from hashlib import sha256
import os
from pathlib import Path

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import native_project_campaign as campaign_module
from riscv2x86_py import native_project_corpus as corpus
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py.verification_boundary import readonly_check
from riscv2x86_py.verification_session import session

from .test_native_project_campaign import campaign
from .test_native_project_diagnostic import diagnostic
from .test_phase225_project_corpus import roster
from .test_project_action_identity_reuse import records


@pytest.mark.parametrize("budget,loads", [(256 * 1024 * 1024, 1), (0, 2)])
def test_source_and_target_parsing_reuse_current_record_bytes(tmp_path, monkeypatch, budget, loads):
    path = tmp_path / "records.json"
    action = records(path)
    parse = d.strict_json
    calls = []

    def counted(raw):
        calls.append(sha256(raw).hexdigest())
        return parse(raw)

    monkeypatch.setattr(d, "strict_json", counted)

    @readonly_check
    def inspect():
        content, target = project._build_records(path)
        assert target["actions"] == [action]
        actions = project.checked_source_actions(path)
        actions[0]["arguments"].clear()
        assert target["actions"] == [action]
        assert content.raw

    with session(budget):
        inspect()
    assert len(calls) == loads


@pytest.mark.parametrize("change", ["content", "symlink"])
def test_build_record_reuse_rechecks_captured_dependency_at_exit(tmp_path, change):
    path = tmp_path / "records.json"
    records(path)
    alias = tmp_path / "alias.json"
    alias.symlink_to(path)

    @readonly_check
    def inspect():
        project.checked_source_actions(alias)
        if change == "content":
            stamp = path.stat()
            raw = path.read_bytes().replace(b"compiler", b"modified")
            assert len(raw) == stamp.st_size
            path.write_bytes(raw)
            os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        else:
            alternate = tmp_path / "alternate.json"
            alternate.write_bytes(path.read_bytes())
            alias.unlink()
            alias.symlink_to(alternate)
        project._build_records(alias)

    with session(), pytest.raises(ValueError, match="VERIFICATION_INPUT_(CONTENT|RESOLUTION)_CHANGED"):
        inspect()


def test_context_readback_validates_formal_campaign_once(roster, monkeypatch):
    root, _, manifest, calls, _, _ = roster
    phases = []
    original = campaign_module.check_progress

    def checked(path):
        phases.append(Path(path).parent.name)
        return original(path)

    monkeypatch.setattr(campaign_module, "check_progress", checked)
    output = root / "corpus"
    value = corpus.execute(manifest, output)
    assert phases.count("preparation") == 3
    assert calls.count("original") == 1 and calls.count("evaluation") == 1
    phases.clear()
    assert corpus.check(output / "progress.json") == value
    assert phases == ["preparation"]


def test_publication_rejects_changed_direct_reference(roster, monkeypatch):
    root, _, manifest, _, _, _ = roster
    publish = corpus.publish_checked

    def tamper(path, value, checker):
        path = Path(path)
        if path.name == "context-result.json":
            child = Path(value["formal"]["path"])
            child.write_bytes(child.read_bytes() + b" ")
        return publish(path, value, checker)

    monkeypatch.setattr(corpus, "publish_checked", tamper)
    result = corpus.execute(manifest, root / "corpus")
    assert result["contextStatuses"] == ["blocked"]
    assert result["records"][0]["result"] is None
    failure = d.read(result["records"][0]["failure"]["path"])
    assert "DEPLOYMENT_INPUT_CHANGED" in failure["detail"]
    assert not list((root / "corpus").rglob("context-result.json"))
