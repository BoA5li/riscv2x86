"""Decoder coverage and environment binding, independent of deployment."""
from hashlib import sha256
import json
import pytest
from riscv2x86_py.csr_metadata_ingress import CsrDecoderProfile, decode_csr_privileged_operations
from riscv2x86_py.pcode_ir import Op, Var, VarKind
from tests.test_csr_access_coverage import model
from tests.test_privileged_state_analysis import _facts


@pytest.mark.parametrize("kind", [1, 2, 3, 5, 6, 7])
@pytest.mark.parametrize("alias", [False, True])
def test_rmw_coverage(kind, alias):
    addr = 0x10000
    word = (0x340 << 20) | ((1 if kind >= 5 else (10 if alias else 11)) << 15) | (kind << 12) | (10 << 7) | 0x73
    meta = decode_csr_privileged_operations(addr=addr, machine_bytes=word.to_bytes(4, "little"),
        xlen_bits=64, profile=CsrDecoderProfile("1.12", 64, ("i", "zicsr")))
    csr = Var(VarKind.REG, "register", 9000, 8, "mscratch")
    rd = Var(VarKind.REG, "register", 8272, 8, "a0")
    inp = Var(VarKind.REG, "register", 8280, 8, "a1")
    value = Var(VarKind.UNIQUE, "unique", 128, 8)
    if alias:
        inp = rd
    mask = Var(VarKind.CONST, "const", 1, 8) if kind >= 5 else inp
    ops = [Op(addr, "COPY", value, [mask]), Op(addr, "COPY", rd, [csr])]
    if kind in (3, 7):
        ops.append(Op(addr, "INT_NEGATE", value, [value]))
    code = {1: "COPY", 2: "INT_OR", 3: "INT_AND"}[kind % 4]
    ops.append(Op(addr, code, csr, [value] if code == "COPY" else [csr, value]))
    ids = ("riscv.csr.mscratch",)
    facts = _facts(readable=ids, writable=ids)
    state = model(ops, meta, facts=facts)
    assert state.complete and len(state.csr_effects) == 1
    assert not model(ops, meta, facts=_facts(readable=ids, writable=())).csr_effects[0].access_allowed
    if alias and kind < 5:
        stale = model([ops[1], ops[0], *ops[2:]], meta, facts=facts)
        assert not stale.complete or len(stale.csr_effects) > 1
    for bad in (ops + [ops[-1]], [Op(addr, "COPY", value, [csr])] + ops,
                [Op(addr, "COPY", value, [Var(VarKind.CONST, "const", 3, 8)])] + ops[1:],
                [ops[0], Op(addr, "COPY", rd, [value])] + ops[2:]):
        result = model(bad, meta, facts=facts)
        assert not result.complete or len(result.csr_effects) > 1


def test_execution_snapshot(tmp_path):
    from tests.test_csr_family_environment import logical_contract, load_csr_environment_contract
    from tests.test_privileged_execution_sidecar import _v2_sidecar
    from riscv2x86_py.privileged_execution_sidecar import privileged_execution_sidecar_from_dict
    from riscv2x86_py.csr_execution_binding import checked_execution
    side = _v2_sidecar()
    fid = "fragment:csr-time"
    side["fragments"][0]["fragmentId"] = fid
    facts = privileged_execution_sidecar_from_dict(side).facts_for(fid)
    src, path, _ = logical_contract(tmp_path, source_execution=facts)
    env = load_csr_environment_contract(path, source=src)
    from riscv2x86_py.csr_execution_binding import bind_state_execution
    from tests.test_csr_access_coverage import region
    state = model(*region(), facts=facts)
    assert bind_state_execution(state, facts, env.runtime_registry).controlled_execution_facts == facts
    data = json.dumps(side).encode()
    digest = "sha256:" + sha256(data).hexdigest()
    assert checked_execution(data, digest, env, [fid], env.source_digest) == side
    for payload, ids in ((data + b" ", [fid]), (data, [fid, "other"])):
        with pytest.raises(ValueError):
            checked_execution(payload, digest, env, ids, env.source_digest)
    side["fragments"][0]["sourceIsaExtensions"].append("a")
    changed = json.dumps(side).encode()
    with pytest.raises(ValueError, match="BINDING_MISMATCH"):
        checked_execution(changed, "sha256:" + sha256(changed).hexdigest(), env, [fid], env.source_digest)


def test_inventory_pins_execution_bytes(tmp_path, monkeypatch):
    import sys
    from riscv2x86_py import automatic_batch_cli as auto
    src = tmp_path / "src"
    src.mkdir()
    (src / "unit.c").write_text("int main(void){return 0;}")
    artifact = tmp_path / "unit.c.csr-execution.json"
    artifact.write_bytes(b"{}")
    monkeypatch.setattr(auto, "inspect_entry_points", lambda *a, **kw: (True, ()))
    monkeypatch.setattr(auto, "_sysroot", lambda: "/rootfs")
    inv = tmp_path / "inventory"
    auto.prepare_automatic_inventory(src, inv, frontend=sys.executable,
                                     csr_execution_directory=tmp_path)
    doc = json.loads(next((inv / "cases").rglob("riscv2x86-evaluation.json")).read_text())
    cmd = doc["request"]["translationCommand"]
    pos = cmd.index("--csr-execution-binding")
    assert cmd[pos+1:pos+3] == [str(artifact), "sha256:" + sha256(b"{}").hexdigest()]
