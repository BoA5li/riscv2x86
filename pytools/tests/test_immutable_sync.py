import json
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from riscv2x86_py import automatic_batch_cli as auto, immutable_sync as sync
from riscv2x86_py import fence_program_validation as fence
from riscv2x86_py.l3_trace_support import digest


class ImmutableSyncTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        src = self.root / "input"
        src.mkdir()
        self.src = src / "renamed.c"
        self.asm = '__asm__ volatile ("fence.i" ::: "memory");'
        self.src.write_text("int publish(int x){" + self.asm + "return x;}\n")
        self.driver = self.root / "invoke.c"
        self.driver.write_text("int main(void){return publish(8)!=8;}\n")
        self.manifest = self.root / "renamed.harness.json"
        self.manifest.write_text(json.dumps(dict(schemaVersion=auto.EXPLICIT_HARNESS_SCHEMA,
            sourceRelativePath=self.src.name, harnessPath=self.driver.name, inputDomainId=sync.DOMAIN)))
        self.binding = auto._explicit_harness(self.src, src, self.root)
        begin = self.src.read_text().index(self.asm)
        self.f = NS(fragment=NS(id="f", rawAsmText=self.asm, enclosingFunction="publish",
            compilerFragmentJoin=dict(disposition="matched", fragmentId="f",
                                      candidateIdentity="candidate", closureIdentity="closure")),
            sourceDigest=digest(self.src), rewriteBeginOffset=begin,
            rewriteEndOffset=begin+len(self.asm), rawSourceText=self.asm)

    def test_inventory(self):
        for enabled in (True, False):
            inv = self.root / str(enabled)
            with patch.object(auto, "inspect_entry_points", return_value=(False, ())), \
                    patch.object(auto, "_sysroot", return_value="/rootfs"):
                auto.prepare_automatic_inventory(self.src.parent, inv, frontend=sys.executable,
                    closed_program=enabled, harness_directory=self.root)
            docs = [json.loads(p.read_text()) for p in (inv / "cases").rglob("*.json")]
            cmd, = [x["request"]["translationCommand"] for x in docs if "request" in x]
            self.assertEqual("--immutable-driver" in cmd, enabled)
            if enabled:
                self.assertEqual(json.loads(cmd[cmd.index("--immutable-driver")+1]), self.binding)

    def test_binding(self):
        with self.assertRaises(ValueError):
            sync.combined(self.src, dict(self.binding, inputDomainId="other"))
        self.driver.write_text("int main(void){return 0;}")
        with self.assertRaisesRegex(ValueError, "DRIVER_CHANGED"):
            sync.combined(self.src, self.binding)
        self.f.fragment.compilerFragmentJoin = {}
        with self.assertRaisesRegex(ValueError, "COMPILER_BINDING"):
            sync.bind(self.src, self.f, self.binding, "clang", "/")

    def test_approval(self):
        from riscv2x86_py.phase6c_constraints import TargetEnvironment
        from dataclasses import replace
        env = TargetEnvironment.fixed_sysv_amd64_gnu_att()
        model = NS(shell=NS(is_volatile=True, has_external_control_flow=False, clobbers=("memory",)),
                   memory=NS(has_instruction_barrier=True), operands=NS(operands=()),
                   control_flow=NS(has_asm_goto=False))
        ctx = NS(fragment=self.f.fragment, sourceModel=model)
        self.assertIsNone(sync.approve(ctx, env, sync.CODE))
        with patch.object(sync, "inspect", return_value=(("main", "publish"),)):
            bound = sync.bind(self.src, self.f, self.binding, "clang", "/")
        env = replace(env, closed_fence_context=bound)
        self.assertIsNone(sync.approve(ctx, env, bytes.fromhex("0f003003")))
        artifact = sync.approve(ctx, env, sync.CODE)
        sync.check(json.loads(json.dumps(artifact)), sync.MARKER)
        from riscv2x86_py.l3_intent_requirements import classify_l3_requirements
        row, = classify_l3_requirements(dict(findings=[dict(fragment=vars(self.f.fragment),
            translationOutcome="emitted", machineCodeHex=sync.CODE.hex(), sourceDigest=self.f.sourceDigest,
            approvalArtifact=artifact)])).requirements
        self.assertEqual(row["eligibilityStatus"], "eligible")
        self.assertEqual(row["requiredProperties"][0]["propertyId"], "immutable-local-fetch.executed-marker")
        model.shell.is_volatile = False
        self.assertIsNone(sync.approve(ctx, env, sync.CODE))
        model.shell.is_volatile = True
        model.shell.clobbers = ()
        self.assertIsNone(sync.approve(ctx, env, sync.CODE))
        with self.assertRaises(ValueError):
            sync.check(artifact, "")
        artifact["orderingProofScope"]["function"] = "other"
        with self.assertRaises(ValueError):
            sync.check(json.loads(json.dumps(artifact)), sync.MARKER)
        model.shell.is_volatile = False
        self.assertIsNone(sync.approve(ctx, env, sync.CODE))
        model.shell.is_volatile = True
        model.shell.clobbers = ()
        self.assertIsNone(sync.approve(ctx, env, sync.CODE))

    @unittest.skipUnless(shutil.which("clang"), "clang unavailable")
    def test_real_closure_and_store(self):
        sync.bind(self.src, self.f, self.binding, "clang", "/")
        self.driver.write_text("int main(void){int a=0; a=publish(8); return a;}")
        self.binding["harnessDigest"] = digest(self.driver)
        with self.assertRaisesRegex(ValueError, "UNPROVED_EFFECT"):
            sync.bind(self.src, self.f, self.binding, "clang", "/")

    @unittest.skipUnless(shutil.which("gcc"), "gcc unavailable")
    def test_native_marker(self):
        target = self.root / self.src.name
        target.write_text(self.src.read_text().replace(self.asm, sync.MARKER))
        unit = self.root / "unit.c"
        unit.write_bytes(sync.combined(target, self.binding))
        binary, _, mech = fence.build(unit, "target", "gcc", self.root, "publish")
        fence.execute(self.root, "run", [binary])
        scope = dict(deploymentContract=sync.DOMAIN)
        src = fence.mechanism(sync.CODE, 243)
        self.assertEqual(src["kind"], "instruction-stream-sync")
        fence.verify_machine(src, mech, scope)
        with self.assertRaises(ValueError):
            fence.verify_machine(src, fence.mechanism(bytes.fromhex("0faef0"), 62), scope)
