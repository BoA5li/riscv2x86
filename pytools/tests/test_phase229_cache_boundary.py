from copy import deepcopy
import json
from pathlib import Path

import pytest

from riscv2x86_py import program_machine_inventory as machine
from riscv2x86_py.program_machine_call_declarations import attach
from riscv2x86_py.verification_session import session
from riscv2x86_py.verification_boundary import readonly_check
from riscv2x86_py import native_verifier_manifest as verifier
from .test_phase217_machine_prerequisites import native


def test_declaration_binding_independent_of_aliases_and_serialization(tmp_path):
    value = native(tmp_path,'call other@PLT\nret')
    raw=(tmp_path/'body.so').read_bytes()
    with session(): cached=machine.derive(raw,'subject')
    with session(0): uncached=machine.derive(raw,'subject')
    assert cached==uncached
    declaration={'compilerLinkerName':'other','scope':'observation-only'}
    shared=attach(uncached,[declaration])
    split=attach(json.loads(json.dumps(cached)),[declaration])
    assert shared==split
    for call in shared['machineControlPrerequisites']['callSites']:
        if call['targetIdentity'] is not None:
            assert 'compilerDeclarationObservations' in call['targetIdentity']
    assert attach(deepcopy(shared),[declaration])==shared


def test_readonly_boundary_scans_sources_twice_not_per_child(monkeypatch):
    calls=[]; original=verifier.capture
    def capture(root): calls.append(root);return original(root)
    monkeypatch.setattr(verifier,'capture',capture)
    @readonly_check
    def child(): return verifier.current()
    @readonly_check
    def parent():
        first=child()
        for _ in range(5): assert child()==first
        return first
    assert parent()['verifierIdentity']
    assert len(calls)==2
    parent();assert len(calls)==4


def test_source_boundary_mutation_fails_at_exit(tmp_path,monkeypatch):
    # Use an isolated package tree, never edit the running verifier package.
    root=tmp_path/'package';root.mkdir();(root/'__init__.py').write_text('')
    monkeypatch.setattr(verifier,'_origins',lambda:root)
    @readonly_check
    def operation():
        verifier.current();(root/'added.py').write_text('x=1\n')
    with pytest.raises(ValueError,match='CONTENT_OR_POLICY_CHANGED'):
        operation()


def test_external_command_cannot_run_inside_readonly_boundary(tmp_path):
    from riscv2x86_py.native_project_evaluation import command
    @readonly_check
    def operation(): return command(['/bin/true'],str(tmp_path),{},tmp_path/'command',10)
    with pytest.raises(ValueError,match='READONLY_BOUNDARY_EXTERNAL_COMMAND_FORBIDDEN'):
        operation()
    assert not (tmp_path/'command').exists()
