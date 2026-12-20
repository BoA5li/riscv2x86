"""Exercise actual Phase 6C constraints and the translation-only runner."""
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace as NS
import unittest

from riscv2x86_py.c_module.phase6c_x86_atomic_barrier import derive_x86_barrier_constraints
from riscv2x86_py.fence_semantics import (
    FenceOrderObligations, RW_PAIRS, WB_FENCE_CONTRACT, WB_FENCE_DOMAIN,
    READ_FENCE_CONTRACT, READ_FENCE_DOMAIN, base_order_covers,
)
from riscv2x86_py.source_model import SourceBarrierScope, SourceFenceOrdering as Order
from riscv2x86_py.plan_types import TargetLoweringKind
from riscv2x86_py.phase6c_constraints import TargetEnvironment, TargetArchitecture, TargetAsmDialect, TargetAbi

MFENCE = "x86.gnu-att.mfence.ordinary-rw.v2"


def derive(ordering, contract, *, enabled=True, volatile=True):
    features = {"x86:hardware_fence", WB_FENCE_DOMAIN, READ_FENCE_DOMAIN}
    env = TargetEnvironment(TargetArchitecture.X86_64, TargetAsmDialect.GNU_ATT, TargetAbi.SYSV_AMD64,
                            available_features=frozenset(features if enabled else ()))
    source = NS(
        operation=NS(complete=True, has_control_flow=False, has_call=False, has_return=False),
        barrier=NS(complete=True, present=True, speculation_control=False,
                   hardware_memory_barrier=True, compiler_barrier=True,
                   instruction_serializing=False, scope=SourceBarrierScope.SYSTEM,
                   ordering=ordering),
        atomic=NS(present=False), shell=NS(is_volatile=volatile, clobbers=("memory",)),
        memory=NS(has_unknown_barrier=False, has_instruction_barrier=False,
                  reads_memory=False, writes_memory=False))
    plan = NS(kind=TargetLoweringKind.X86_BARRIER, plan_id="test",
              metadata={"renderer_semantic_contract_id": contract})
    return derive_x86_barrier_constraints(source, plan, env)


class TestDirectionalFence(unittest.TestCase):
    def test_matrix(self):
        for order in Order:
            before, after = order.name.split("_")
            required = {(a, b) for a in before for b in after}
            for contract, guaranteed in (
                (WB_FENCE_CONTRACT, set(RW_PAIRS) - {("W", "R")}),
                (READ_FENCE_CONTRACT, {("R", "R")}),
                (MFENCE, set(RW_PAIRS)),
            ):
                with self.subTest(order=order, contract=contract):
                    result = derive(order, contract)
                    if contract == MFENCE:
                        self.assertEqual(result.success, order == Order.RW_RW)
                    else:
                        env = NS(compiler_family="gnu", available_features={WB_FENCE_DOMAIN, READ_FENCE_DOMAIN})
                        covered = base_order_covers(contract, order, SourceBarrierScope.SYSTEM, env)
                        self.assertEqual(covered, required <= guaranteed)
                        self.assertEqual(result.success, covered)
                    if result.success:
                        continue
                    d = result.details
                    self.assertEqual(set(map(tuple, json.loads(d["uncoveredPairs"]))), required - guaranteed)
                    extra = guaranteed - required
                    self.assertEqual(set(map(tuple, json.loads(d["contextProofPairs"]))),
                                     extra if required <= guaranteed else set())
                    self.assertEqual(d["fenceOrderDecision"], "missing-required-order"
                                     if required - guaranteed else "context-proof-required")

    def test_unavailable(self):
        for result in (derive(Order.RW_R, MFENCE, enabled=False),
                       derive(Order.R_R, WB_FENCE_CONTRACT, volatile=False)):
            self.assertFalse(result.success)
            self.assertEqual(result.details["fenceOrderDecision"], "target-inapplicable")
            self.assertEqual(json.loads(result.details["contextProofPairs"]), [])

    def test_invalid_pairs(self):
        for pairs in ((), (("I", "R"),), (("W", "R"),) * 2):
            with self.assertRaises(ValueError):
                FenceOrderObligations(pairs, RW_PAIRS, True)

    def test_batch(self):
        runner = Path(__file__).resolve().parents[2] / "experiment/run_phase343_translate_batch.py"
        classify = runpy.run_path(str(runner))["classify"]
        for order, expected in ((Order.RW_R, [["R", "W"], ["W", "W"]]),
                                (Order.W_RW, [["R", "R"], ["R", "W"]])):
            plans = [{"details": dict(derive(order, contract).details)}
                     for contract in (WB_FENCE_CONTRACT, MFENCE)]
            with TemporaryDirectory() as tmp:
                path = Path(tmp)
                finding = {"fragment": {"id": "f", "enclosingFunction": "fn"},
                           "translationPlanAttempts": plans}
                attempt = {"fragmentId": "f", "artifactId": "a", "translationOutcome": "unsupported"}
                for filename, data in (
                    ("translated.json", {"findings": [finding]}),
                    ("translated.json.attempts.json", {"attempts": [attempt]}),
                    ("candidate-manifest.json", {"edits": []}),
                ):
                    (path / filename).write_text(json.dumps(data))
                status, probes = classify({"probes": [{"function": "fn"}]}, path)
                self.assertEqual(status, "no_candidate_staged")
                self.assertEqual(probes[0]["fenceContextObligations"],
                                 [{"candidateIndex": 1, "additionalPairs": expected}])

    def test_replay_guard(self):
        import sys
        from unittest.mock import patch
        runner = Path(__file__).resolve().parents[2] / "experiment/replay_fence_translation.py"
        with patch.object(sys, "path", [str(runner.parent), *sys.path]):
            script = runpy.run_path(str(runner))
        with TemporaryDirectory() as tmp, patch("subprocess.run") as run:
            root = Path(tmp)
            (root / "source").mkdir()
            src = root / "source/input.c"
            src.write_text("void fn(void) {}")
            (root / "compiler-report.json").write_text('{"findings":[{}]}')
            joins = root / "compiler-fragment-joins.json"
            joins.write_text('{"sourceDigest":"wrong"}')
            row = {"file": "input.c", "probes": [{"function": "fn"}], "status": "no_candidate_staged"}
            args = (root, root, root, {"assumeOrdinaryWbScalarOrder": True}, row, root)
            with self.assertRaises(ValueError):
                script["replay"](*args)
            run.assert_not_called()
            joins.write_text(json.dumps({"sourceDigest": "sha256:" + script["digest"](src)}))
            (root / "translated.json").write_text(
                '{"findings":[{"fragment":{"id":"f","enclosingFunction":"fn"}}]}')
            (root / "translated.json.attempts.json").write_text(
                '{"attempts":[{"fragmentId":"f","artifactId":"a","translationOutcome":"unsupported"}]}')
            (root / "candidate-manifest.json").write_text('{"edits":[]}')
            self.assertEqual(script["replay"](*args)["status"], "no_candidate_staged")
            self.assertEqual(run.call_count, 2)
            self.assertIn("--assume-ordinary-wb-scalar-order", run.call_args_list[0].args[0])
            self.assertNotIn("--assume-ordinary-wb-read-order", run.call_args_list[0].args[0])
