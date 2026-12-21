"""Directional fences in a closed caller context. No seed ids or addresses."""
from dataclasses import replace
from pathlib import Path
import shutil
import platform
import subprocess
import tempfile
from types import SimpleNamespace as NS
import unittest

from riscv2x86_py.c_module.phase6c_x86_atomic_barrier import derive_x86_barrier_constraints
from riscv2x86_py.fence_context import ClosedFenceContext, MFENCE, closed_calls
from riscv2x86_py.fence_program_validation import build, hits, verify_machine
from riscv2x86_py.l3_fence_machine import mechanism
from riscv2x86_py.phase6c_constraints import TargetEnvironment
from riscv2x86_py.phase6d_atomic import prove_barrier
from riscv2x86_py.phase6d_common import SemanticProofRequest
from riscv2x86_py.phase6f_contract_registry import _x86_barrier_recipe
from riscv2x86_py.plan_types import TargetLoweringKind
from riscv2x86_py.source_model import SourceBarrierScope, SourceFenceOrdering


def tree(symbol="printf", fmt='"%016lx"', param="unsigned long"):
    def fn(name, *body):
        return dict(kind="FunctionDecl", name=name, inner=[dict(kind="CompoundStmt", inner=list(body))])

    def call(name, *args):
        ref = dict(kind="DeclRefExpr", referencedDecl=dict(kind="FunctionDecl", name=name))
        return dict(kind="CallExpr", inner=[ref, *args])

    asm = dict(kind="GCCAsmStmt", range={"begin": {"offset": 12}})
    io = call(symbol, dict(kind="StringLiteral", value=fmt), dict(type=dict(qualType=param)))
    return dict(inner=[fn("main", call("unit"), io), fn("unit", asm),
                       fn("unreachable", call("unknown"))])


def candidate(order):
    ctx = ClosedFenceContext("sha256:" + "a"*64, "fragment", "unit", order, closed_calls(tree(), "unit", 12))
    env = replace(TargetEnvironment.fixed_sysv_amd64_gnu_att(
        available_features={"x86:hardware_fence"}), closed_fence_context=ctx)
    model = NS(
        operation=NS(kind=NS(value="hardware_barrier"), complete=True, has_control_flow=False,
                     has_call=False, has_return=False),
        barrier=NS(complete=True, present=True, speculation_control=False,
                   hardware_memory_barrier=True, compiler_barrier=True,
                   instruction_serializing=False, scope=SourceBarrierScope.SYSTEM,
                   ordering=SourceFenceOrdering(order)),
        atomic=NS(present=False), shell=NS(is_volatile=True, clobbers=("memory",),
                                          has_cc_clobber=False, has_memory_clobber=True),
        memory=NS(has_unknown_barrier=False, has_instruction_barrier=False,
                  reads_memory=False, writes_memory=False),
        control_flow=NS(has_asm_goto=False), operands=NS(operands=(), complete=True),
        registers=NS(reads_or_writes_frame_pointer=False, reads_or_writes_stack_pointer=False),
        stack_frame=None, abi_effects=None, privileged_state=None, value_operation=None,
        features=(), reason_codes=(), lrsc_sequence=None, microarch=NS(explicitly_microarch_sensitive=False))
    plan = NS(kind=TargetLoweringKind.X86_BARRIER, plan_id="x86.barrier.mfence",
              metadata={"renderer_semantic_contract_id": MFENCE}, requirements=())
    return model, plan, env


class IsolatedFenceTests(unittest.TestCase):
    def test_constraints_proof_and_recipe(self):
        from riscv2x86_py.fence_context import _closed_order
        masks = {"w": 1, "r": 2, "rw": 3}
        self.assertEqual(len(SourceFenceOrdering), 9)
        for member in SourceFenceOrdering:
            order = member.value
            before, after = order.split("_")
            mask = masks[before] * 16 + masks[after]
            self.assertEqual(_closed_order(((mask << 20) | 15).to_bytes(4, "little")), order)
            model, plan, env = candidate(order)
            derived = derive_x86_barrier_constraints(model, plan, env)
            self.assertTrue(derived.success)
            unscoped = derive_x86_barrier_constraints(model, plan, replace(env, closed_fence_context=None))
            self.assertEqual(unscoped.success, order == "rw_rw")
            if unscoped.success:
                self.assertFalse(hasattr(unscoped.constraints.x86_barrier_contract, "context_identity"))
            request = SemanticProofRequest(model, NS(level=NS(value="architecture_equivalent"), reason_codes=()),
                                           plan, derived.constraints, env,
                                           NS(semantic_contract_ids={MFENCE}, version="test"),
                                           NS(supports_gnu_inline_asm=True, supports_asm_goto=False),
                                           fragment_id="fragment")
            proof = prove_barrier(request)
            self.assertTrue(proof.approved)
            self.assertFalse(prove_barrier(replace(request, fragment_id="other")).approved)
            scope = env.closed_fence_context.scope()
            self.assertIn(scope["scopeIdentity"], proof.evidence.constraints_id)
            from riscv2x86_py.l3_intent_requirements import classify_l3_requirements
            facts = proof.l2_effect_proof_facts.to_dict()
            approval = dict(orderingProofScope=scope, proofIdentity=facts["proofIdentity"],
                            constraintsId=proof.evidence.constraints_id, planId=plan.plan_id,
                            proofStatus="approved", rendererSemanticContractId=MFENCE,
                            sourceFragmentId="fragment", shellSemanticsPreserved=True,
                            l2EffectProofFacts=facts, replacementDigest="test")
            finding = dict(fragment=dict(id="fragment", enclosingFunction="unit"),
                           sourceDigest=scope["sourceDigest"], translationOutcome="emitted",
                           machineCodeHex=((mask << 20) | 15).to_bytes(4, "little").hex(),
                           approvalArtifact=approval)
            row, = classify_l3_requirements({"findings": [finding]}).requirements
            self.assertEqual(row["eligibilityStatus"], "eligible", order)
            self.assertEqual(row["proofIdentity"], facts["proofIdentity"])
            relation, = [r for r in proof.l2_effect_proof_facts.relations if r.source_effect_id == "fence:0"]
            self.assertEqual(relation.relation_kind, "exact" if order == "rw_rw" else "strengthened")
            self.assertEqual(len(relation.ordering_requirements), len(scope["requiredPairs"]))
            _, recipe = _x86_barrier_recipe(NS(plan=plan, constraints=derived.constraints))
            self.assertEqual(recipe.template, "mfence")
            src = mechanism(((mask << 20) | 15).to_bytes(4, "little"), 243)
            verify_machine(src, mechanism(bytes.fromhex("0faef0"), 62), scope)
            for wrong in ("90", "0faee8", "0faef8"):
                with self.assertRaises(ValueError):
                    verify_machine(src, mechanism(bytes.fromhex(wrong), 62), scope)
            with self.assertRaises(ValueError):
                verify_machine(mechanism(bytes.fromhex("0f002003" if mask == 0x33 else "0f003003"), 243),
                               mechanism(bytes.fromhex("0faef0"), 62), scope)

    def test_closed_order_binding_and_exclusions(self):
        from unittest.mock import patch
        from riscv2x86_py.fence_context import try_bind_context
        join = dict(disposition="matched", fragmentId="frag", candidateIdentity="candidate",
                    closureIdentity="closure")
        finding = NS(sourceDigest="digest", fragment=NS(id="frag", enclosingFunction="unit",
                                                       compilerFragmentJoin=join))
        with patch("riscv2x86_py.fence_context.inspect_program", return_value=(("main", "unit"),)) as inspect:
            for mask, order in ((0x33, "rw_rw"), (0x22, "r_r"), (0x11, "w_w")):
                code = ((mask << 20) | 15).to_bytes(4, "little")
                ctx = try_bind_context("test.c", finding, "clang", "/", code)
                self.assertEqual(ctx.source_order, order)
                self.assertEqual(len(ctx.scope()["additionalPairs"]), 0 if mask == 0x33 else 3)
            for code in ("0f100000", "0f00f00f", "0f000000", "0f003083"):
                self.assertIsNone(try_bind_context("test.c", finding, "clang", "/", bytes.fromhex(code)))
            self.assertEqual(inspect.call_count, 3)
            inspect.side_effect = ValueError("fence.context.unknown-external-effect:signal")
            for code in ("0f003003", "0f002002", "0f001001"):
                self.assertIsNone(try_bind_context("test.c", finding, "clang", "/", bytes.fromhex(code)))

    def test_reject_observers(self):
        for ast in (tree("pthread_create"), tree("signal"), tree("unknown"),
                    tree(fmt='"%n"', param="int *"), tree(fmt='"%s"', param="char *"),
                    tree(param="void *")):
            with self.assertRaises(ValueError):
                closed_calls(ast, "unit", 12)
        with self.assertRaises(ValueError):
            closed_calls(tree(), "unit", 10)

    def test_all_masks(self):
        from riscv2x86_py.fence_context import _closed_order
        for mask in range(256):
            code = ((mask << 20) | 15).to_bytes(4, "little")
            admitted = 1 <= mask >> 4 <= 3 and 1 <= (mask & 15) <= 3
            self.assertEqual(_closed_order(code) is not None, admitted, hex(mask))

    def test_conditional_site_and_nonordinary_access(self):
        ast = tree()
        body = ast["inner"][1]["inner"][0]["inner"]
        site = body.pop()
        body.append(dict(kind="IfStmt", inner=[site]))
        self.assertIn(("main", "unit"), closed_calls(ast, "unit", 12))
        for node in (site, dict(kind="AtomicExpr"), dict(kind="CallExpr", inner=[dict(kind="DeclRefExpr")]),
                     dict(kind="UnaryOperator", type=dict(qualType="volatile unsigned long")),
                     dict(kind="DeclRefExpr", type=dict(qualType="Cell", desugaredQualType="_Atomic(int)"))):
            with self.subTest(node=node):
                body.append(node)
                with self.assertRaises(ValueError):
                    closed_calls(ast, "unit", 12)
                body.pop()

    def test_trace(self):
        row = lambda pc: f"Trace 0: 0xabcdef [00000000/{pc:x}/00000000/00000000]"
        region = dict(start=16, end=19)
        self.assertEqual(hits(map(row, [16, 19, 16, 19]), region), 2)
        for pcs in ([], [16], [16, 18, 19], [19, 16]):
            with self.assertRaises(ValueError):
                hits(map(row, pcs), region)

    @unittest.skipUnless(shutil.which("gcc") and platform.machine() == "x86_64", "requires x86 GCC")
    def test_native(self):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t) / "program.c"
            path.write_text('void unit(void){__asm__ volatile ("mfence" ::: "memory");} int main(void){unit();}')
            binary, _, mech = build(path, "target", "gcc", Path(t), "unit")
            self.assertEqual(mech["bytes"], "0faef0")
            subprocess.run([binary], check=True, timeout=5)

    @unittest.skipUnless(shutil.which("clang-10") or shutil.which("clang"), "requires Clang AST")
    def test_real_compiler_binding(self):
        from riscv2x86_py.fence_context import bind_context
        from riscv2x86_py.l3_trace_support import digest
        clang = shutil.which("clang-10") or shutil.which("clang")
        with tempfile.TemporaryDirectory() as t:
            source = Path(t) / "subject.c"
            asm = '__asm__ volatile ("fence rw,r" ::: "memory");'
            body = ('extern int printf(const char *, ...); void probe(void){' + asm +
                    '} int main(void){probe(); printf("%016lx", 1UL); return 0;}')
            source.write_text(body)
            f = NS(fragment=NS(id="fragment", enclosingFunction="probe"),
                   rewriteBeginOffset=body.index(asm), rewriteEndOffset=body.index(asm) + len(asm),
                   rawSourceText=asm, sourceDigest=digest(source))
            ctx = bind_context(source, f, clang, "/usr/riscv64-linux-gnu", bytes.fromhex("0f002003"))
            self.assertEqual(ctx.source_order, "rw_r")
            self.assertIn(("main", "printf"), ctx.calls)
            source.write_text(body + " ")
            with self.assertRaises(ValueError):
                bind_context(source, f, clang, "/usr/riscv64-linux-gnu", bytes.fromhex("0f002003"))
