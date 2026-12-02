import os
from pathlib import Path
import pytest
from riscv2x86_py.verification_boundary import readonly_check
from riscv2x86_py.verification_session import session
from riscv2x86_py import native_captured_deployment as d


def test_shared_owned_bytes_rechecked_at_exit_and_fresh_on_independent_check(tmp_path,monkeypatch):
    path=tmp_path/'data.json';path.write_text('{"value":1}')
    original=Path.read_bytes;reads=[]
    def read(p):
        if p==path:reads.append(1)
        return original(p)
    monkeypatch.setattr(Path,'read_bytes',read)
    @readonly_check
    def operation():
        refs=[d.snapshot(path) for _ in range(25)]
        assert all(r==refs[0] for r in refs)
        first=d.read(path);first['value']=9
        assert d.read(path)=={'value':1}
        return refs[0]
    with session():a=operation()
    assert len(reads)==2
    reads.clear()
    with session(0):b=operation()
    assert a==b and len(reads)==28 # 25 snapshots + 2 JSON reads + exit
    reads.clear();path.write_text('{"value":2}')
    with session():c=operation_changed(path)
    assert c['digest']!=a['digest']


@readonly_check
def operation_changed(path):return d.snapshot(path)


def test_same_size_timestamp_restoration_cannot_hide_mutation(tmp_path):
    path=tmp_path/'value';path.write_bytes(b'old');stamp=path.stat()
    @readonly_check
    def operation():
        d.snapshot(path);path.write_bytes(b'new')
        os.utime(path,ns=(stamp.st_atime_ns,stamp.st_mtime_ns))
    with pytest.raises(ValueError,match='INPUT_CONTENT_CHANGED'):operation()


def test_symlink_retarget_same_bytes_is_rejected(tmp_path):
    a=tmp_path/'a';b=tmp_path/'b';a.write_bytes(b'x');b.write_bytes(b'x')
    link=tmp_path/'link';link.symlink_to(a)
    @readonly_check
    def operation():
        d.snapshot(link);link.unlink();link.symlink_to(b)
    with pytest.raises(ValueError,match='INPUT_RESOLUTION_CHANGED'):operation()


def test_zero_byte_budget_never_reuses_bytes(tmp_path,monkeypatch):
    from riscv2x86_py import verification_inputs as inputs
    monkeypatch.setattr(inputs,'MAX_RETAINED_BYTES',0)
    path=tmp_path/'file';path.write_bytes(b'x')
    @readonly_check
    def operation():
        d.snapshot(path);path.write_bytes(b'y');d.snapshot(path)
    with pytest.raises(ValueError,match='INPUT_CONTENT_CHANGED'):operation()
