"""Exercise the registered extrema CAS loop and its actual x86 execution."""
import ctypes
import itertools
import shutil
import subprocess

import pytest

from riscv2x86_py.atomic_extrema import EXTREMA_CONTRACTS, EXTREMA_ENCODINGS
from riscv2x86_py.candidate_plans import generate_candidate_plans
from riscv2x86_py.phase6c_constraints import TargetEnvironment, derive_target_constraints
from riscv2x86_py.phase6d_common import (
    CompilerCapabilityModel, TargetSemanticCatalog, run_semantic_proof_gate,
)
from riscv2x86_py.phase6e_selection import ApprovedTargetLoweringPlan, SelectionTier
from riscv2x86_py.phase6f_contract_registry import GPR_INTEGER_RENDERER_CONTRACT_REGISTRY
from riscv2x86_py.phase6f_renderer import Phase6FRenderRequest, RendererContext, render_approved_target_lowering
from .test_canonical_atomic_operation import _atomic_model


@pytest.mark.parametrize("width", [32, 64])
@pytest.mark.parametrize("opcode", list(EXTREMA_ENCODINGS))
@pytest.mark.parametrize("discard", [False, True])
def test_extrema_preserves_order_and_executes(tmp_path, width, opcode, discard):
    operation = EXTREMA_ENCODINGS[opcode]
    contract_id = EXTREMA_CONTRACTS[operation]
    feature = "compiler:atomic-builtin"
    capabilities = frozenset({"c_builtin:atomic", "c_builtin:compiler_barrier"})
    env = TargetEnvironment.fixed_sysv_amd64_gnu_att(
        available_features={feature}, builtin_capabilities=capabilities,
    )
    for aq, rl, order in (
        (False, False, "RELAXED"), (True, False, "ACQUIRE"),
        (False, True, "RELEASE"), (True, True, "ACQ_REL"),
    ):
        model = _atomic_model(funct5=opcode, width=width, aq=aq, rl=rl, discard=discard)
        plan = next(plan for plan in generate_candidate_plans(model)
                    if plan.metadata.get("renderer_semantic_contract_id") == contract_id)
        derived = derive_target_constraints(source_model=model, candidate_plan=plan, target_environment=env)
        assert derived.success, derived
        proof = run_semantic_proof_gate(
            source_model=model, preservation_decision=model.preservation, candidate_plan=plan,
            constraints=derived.constraints, target_environment=env,
            target_semantic_catalog=TargetSemanticCatalog(
                frozenset({plan.kind}), frozenset({contract_id}), "extrema-test",
            ),
            compiler_capabilities=CompilerCapabilityModel(False, False, capabilities),
        )
        assert proof.approved, proof
        approved = ApprovedTargetLoweringPlan(
            plan, derived.constraints, proof, proof.evidence.source_model_id,
            proof.evidence.preservation_decision_id, proof.evidence.target_environment_id,
            "test", "1", SelectionTier.PUBLIC_PORTABLE,
        )
        registered = GPR_INTEGER_RENDERER_CONTRACT_REGISTRY.resolve(approved)
        rendered = render_approved_target_lowering(Phase6FRenderRequest(
            approved, env, RendererContext({plan.plan_id: registered}, {0: "result", 1: "ptr"}),
        ))
        text = rendered.emitted_text
        assert text, rendered.diagnostics
        assert f"__ATOMIC_{order}, __ATOMIC_RELAXED" in text

    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("host GCC required")
    source = tmp_path / "atomic.c"
    lib = tmp_path / "atomic.so"
    source.write_text(f"unsigned long run(__UINT{width}_TYPE__ *ptr, unsigned long result) "
                      f"{{ {text} return result; }}")
    subprocess.run([cc, "-shared", "-fPIC", "-O2", "-Wall", "-Werror",
                    str(source), "-o", str(lib)], check=True, capture_output=True)
    fn = ctypes.CDLL(str(lib)).run
    carrier = ctypes.c_uint32 if width == 32 else ctypes.c_uint64
    fn.argtypes = [ctypes.POINTER(carrier), ctypes.c_uint64]
    fn.restype = ctypes.c_uint64
    mask = (1 << width) - 1
    signed_carrier = ctypes.c_int32 if width == 32 else ctypes.c_int64
    key = (lambda n: signed_carrier(n).value) if not operation.endswith("u") else (lambda n: n)
    choose = min if "min" in operation else max
    edges = (0, 1, mask >> 1, 1 << (width - 1), mask, (1 << 64) - 1)
    for initial, value in itertools.product(edges, repeat=2):
        obj = carrier(initial)
        old = obj.value
        returned = fn(ctypes.byref(obj), value)
        assert returned == (value if discard else (
            ctypes.c_uint64(ctypes.c_int32(old).value).value if width == 32 else old
        ))
        assert obj.value == choose(old, value & mask, key=key)
