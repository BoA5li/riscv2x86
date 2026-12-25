"""Exercise the registered extrema CAS loop and its actual x86 execution."""
import ctypes
from concurrent.futures import ThreadPoolExecutor
import itertools
import shutil
import subprocess
import threading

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
@pytest.mark.parametrize("paired", [False, True], ids=["host", "rv64-x86"])
@pytest.mark.parametrize("form", ["read_write", "discard", "separate"])
def test_extrema_preserves_order_and_executes(tmp_path, width, opcode, form, paired):
    discard = form == "discard"
    separate = form == "separate"
    cc = shutil.which("gcc")
    if not cc:
        pytest.skip("host GCC required")
    rv_cc = shutil.which("riscv64-linux-gnu-gcc")
    qemu = shutil.which("qemu-riscv64")
    if paired and not (rv_cc and qemu):
        pytest.skip("RV64 GCC and qemu-riscv64 required")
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
        model = _atomic_model(funct5=opcode, width=width, aq=aq, rl=rl, discard=discard, separate_result=separate)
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
            approved, env, RendererContext({plan.plan_id: registered}, {0: "result", 1: "ptr", 2: "value"}),
        ))
        text = rendered.emitted_text
        assert text, rendered.diagnostics
        assert f"__ATOMIC_{order}, __ATOMIC_RELAXED" in text

    source = tmp_path / "atomic.c"
    lib = tmp_path / "atomic.so"
    parameter = "value" if separate else "result"
    declaration = "unsigned long result;" if separate else ""
    function = (f"unsigned long run(__UINT{width}_TYPE__ *ptr, unsigned long {parameter}) "
                f"{{ {declaration} {text} return result; }}")
    if paired:
        mnemonic = f"amo{operation.removeprefix('fetch_')}.{'w' if width == 32 else 'd'}.aqrl"
        if separate:
            asm = f'"{mnemonic} %0, %2, (%1)" : "=r"(result) : "r"(ptr), "r"(value) : "memory"'
        elif discard:
            asm = f'"{mnemonic} zero, %0, (%1)" :: "r"(result), "r"(ptr) : "memory"'
        else:
            asm = f'"{mnemonic} %0, %0, (%1)" : "+r"(result) : "r"(ptr) : "memory"'
        rv_function = (f"unsigned long run(__UINT{width}_TYPE__ *ptr, unsigned long {parameter}) "
                       f"{{ {declaration} __asm__ volatile ({asm}); return result; }}")
        _check_paired_history(tmp_path, width, operation, discard, function, rv_function, cc, rv_cc, qemu)
        return
    source.write_text(function)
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

    # Each concurrent history must admit a serial order with the same
    # returned old values and final state. This does not assume a retry
    # actually happened or substitute for a memory-order litmus test.
    initial = mask >> 2
    updates = (0, mask, 1 << (width - 1), (mask >> 1) - 1)
    with ThreadPoolExecutor(max_workers=len(updates)) as pool:
        for _ in range(16):
            obj = carrier(initial)
            gate = threading.Barrier(len(updates))
            def participant(value):
                gate.wait(timeout=5)
                return fn(ctypes.byref(obj), value)
            futures = [pool.submit(participant, value) for value in updates]
            observed = [future.result(timeout=10) & mask for future in futures]

            def matches(order):
                old = initial
                for index in order:
                    if not discard and observed[index] != old:
                        return False
                    old = choose(old, updates[index], key=key)
                return old == obj.value

            assert any(matches(order) for order in itertools.permutations(range(len(updates))))


def _check_paired_history(tmp_path, width, operation, discard, target, source, cc, rv_cc, qemu):
    harness = r"""
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

static pthread_barrier_t barrier;
static WORD object;
static unsigned long values[] = {0, (WORD)-1, (WORD)1 << (sizeof(WORD)*8-1), 1};
static unsigned long returned[4];

static void *worker(void *data) {
    unsigned index = *(unsigned *)data;
    pthread_barrier_wait(&barrier);
    returned[index] = run(&object, values[index]);
    return NULL;
}

int main(void) {
    unsigned indexes[] = {0, 1, 2, 3};
    pthread_t threads[4];
    for (int repetition = 0; repetition < 16; ++repetition) {
        object = ((WORD)-1) >> 2;
        if (pthread_barrier_init(&barrier, NULL, 4)) abort();
        for (int i = 0; i < 4; ++i)
            if (pthread_create(&threads[i], NULL, worker, &indexes[i])) abort();
        for (int i = 0; i < 4; ++i)
            if (pthread_join(threads[i], NULL)) abort();
        if (pthread_barrier_destroy(&barrier)) abort();
        printf("%lu %lu %lu %lu %lu\n", (unsigned long)object,
               returned[0], returned[1], returned[2], returned[3]);
    }
}
"""
    mask = (1 << width) - 1
    sign_bit = 1 << (width - 1)
    updates = (0, mask, sign_bit, 1)

    def order_key(value):
        return value if operation.endswith("u") else value ^ sign_bit

    choose = min if "min" in operation else max
    allowed = set()
    for permutation in itertools.permutations(range(len(updates))):
        old = mask >> 2
        returns = [0] * len(updates)
        for index in permutation:
            returns[index] = updates[index] if discard else old
            if not discard and width == 32 and old & sign_bit:
                returns[index] |= ((1 << 64) - 1) ^ mask
            old = choose(old, updates[index], key=order_key)
        allowed.add((old, *returns))

    for side, compiler, flags, runner, function in (
        ("rv64", rv_cc, ["-static", "-march=rv64gc", "-mabi=lp64d"], [qemu], source),
        ("x86", cc, [], [], target),
    ):
        program = tmp_path / f"{side}.c"
        executable = tmp_path / side
        program.write_text(f"#define WORD __UINT{width}_TYPE__\n{function}\n{harness}")
        build = subprocess.run(
            [compiler, *flags, "-O2", "-Wall", "-Werror", "-pthread", str(program), "-o", str(executable)],
            capture_output=True, text=True, timeout=30,
        )
        assert build.returncode == 0, build.stderr
        output = subprocess.check_output([*runner, str(executable)], text=True, timeout=30)
        histories = [tuple(map(int, line.split())) for line in output.splitlines()]
        assert len(histories) == 16
        assert all(history in allowed for history in histories), (side, histories)


@pytest.mark.parametrize("encoding", ["2fa5c580", "2fa5c5c0"])
@pytest.mark.parametrize("mutation", [None, "predicate", "store_value", "exit", "store_address"])
def test_archived_word_extrema_branch_is_closed_only_with_matching_dataflow(encoding, mutation):
    from dataclasses import replace
    import pypcode
    from riscv2x86_py.atomic_extrema import has_closed_lifter_branch
    from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
    from riscv2x86_py.lift import lift
    from riscv2x86_py.pcode_ir import from_lifted

    ctx = pypcode.Context("RISCV:LE:64:default")
    registers = {("register", ctx.registers[name].offset, width): name
                 for name in ("a0", "a1", "a2") for width in (4, 8)}
    lifted = lift(bytes.fromhex(encoding), xlen=64,
                  register_name_resolver=PythonRunRegisterNameResolver(registers),
                  require_authoritative_register_names=True)
    assert lifted.ok, lifted.error
    blocks, summary = from_lifted(lifted.insns)
    operations = blocks[0].instructions[0].ops
    branch = next(op for op in operations if op.opcode == "CBRANCH")
    store = next(op for op in operations if op.opcode == "STORE")
    compare = next(op for op in operations if op.output == branch.inputs[1])
    if mutation == "predicate":
        compare.inputs.reverse()
    elif mutation == "store_value":
        store.inputs[2] = compare.inputs[0]
    elif mutation == "exit":
        branch.inputs[0] = replace(branch.inputs[0], offset=branch.inputs[0].offset + 4)
    elif mutation == "store_address":
        store.inputs[1] = replace(store.inputs[1], offset=store.inputs[1].offset + 1024)
    assert has_closed_lifter_branch(blocks, summary.atomic_semantics) is (mutation is None)
