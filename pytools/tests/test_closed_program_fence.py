"""Closed-program evidence must cross the ordinary request and registry."""
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from riscv2x86_py import closed_program as cp, evaluation as ev
from riscv2x86_py.fence_context import ISOLATED, try_bind_context
from riscv2x86_py.translation_validation import (
    ProgramArtifact, TargetEnvironment, TranslationArtifact, ValidationLayerResult,
    ValidationLevel, load_validation_plan, run_translation_validation,
)
from riscv2x86_py.validation_status import PreservationMode, ValidationStatus as Status


class ClosedProgramTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.report = self.work / "translated.json"
        from riscv2x86_py.fence_context import ClosedFenceContext, MFENCE
        source = cp.identity("source")
        self.scope = ClosedFenceContext(source, "id", "independent", "rw_rw", ()).scope()
        self.proof = cp.identity("proof")
        facts = dict(complete=True, proofIdentity=self.proof, fragmentId="id", planIdentity="plan",
                     constraintIdentity=self.scope["scopeIdentity"])
        facts["factsIdentity"] = cp.identity(facts)
        self.report.write_text(json.dumps({"findings": [{
            "fragment": {"id": "id", "enclosingFunction": "independent"},
            "sourceDigest": source, "translationOutcome": "emitted", "machineCodeHex": "0f003003",
            "approvalArtifact": dict(planId="plan", l2EffectProofFacts=facts, orderingProofScope=self.scope, sourceFragmentId="id",
                proofIdentity=self.proof, proofStatus="approved", rendererSemanticContractId=MFENCE,
                shellSemanticsPreserved=True, replacementDigest="marker",
                constraintsId=self.scope["scopeIdentity"])}]}))
        self.plan = self.work / "plan.json"
        self.specs = cp.specs(self.plan, "clang", "/rootfs")

    def test_resolve_by_scope(self):
        req = ev.EvaluationRequest(str(self.work), "new.c", "new.c", "r", "a", str(self.plan),
                                   "env", {"validators": {}}, {}, self.specs["source_build"],
                                   self.specs["target_build"],
                                   ("cmd", "--closed-program", "--inspection-sysroot", "/rootfs"))
        resolved = cp.resolve_request(req, self.report, self.work)
        self.assertEqual(resolved.runtime_registry_template, self.specs["runtime_registry_template"])
        with self.assertRaises(ValueError):
            cp.resolve_request(resolved, self.report, self.work)
        self.report.write_text('{"findings":[{}]}')
        self.assertIs(cp.resolve_request(req, self.report, self.work), req)

    def test_interface_contract_avoids_runtime_harness(self):
        from riscv2x86_py import automatic_translation_command as command
        report = json.loads(self.report.read_text())
        item, = report["findings"]
        item["translationOutcome"] = "emitted"
        with patch.object(command, "materialize_automatic_l2_authority") as runtime:
            command.prepare_l2_authority(report, (), "frontend", closed_program=True)
            runtime.assert_not_called()
            command.prepare_l2_authority(report, (), "frontend", closed_program=False)
            runtime.assert_called_once()
            runtime.reset_mock()
            item["approvalArtifact"].pop("orderingProofScope")
            command.prepare_l2_authority(report, (), "frontend", closed_program=True)
            runtime.assert_called_once()

    def test_no_context_on_missing_evidence(self):
        self.assertIsNone(try_bind_context("x", None, "clang", "/", bytes.fromhex("13000000")))
        with patch("riscv2x86_py.fence_context.inspect_program", side_effect=ValueError("observer")):
            self.assertIsNone(try_bind_context("x", None, "clang", "/", bytes.fromhex("0f002003")))

    @unittest.skipUnless(shutil.which("gcc") and platform.machine() == "x86_64" and sys.platform.startswith("linux"), "requires Linux GCC")
    def test_target_build_command(self):
        src = self.work / "other.c"
        src.write_text('void independent(void){__asm__ volatile("mfence" ::: "memory");}'
                       'int main(void){independent();return 0;}')
        out = self.work / self.specs["target_build"].output_relative_path
        out.parent.mkdir()
        args = ev._replace(list(self.specs["target_build"].command), {
            "TARGET_PATH": str(src), "OUTPUT": str(out), "TRANSLATED_REPORT": str(self.report)})
        subprocess.run(args, check=True)
        self.assertTrue(out.is_file())
        subprocess.run([out], check=True)

    def dispatch(self, wrong_output=False, timeout=False):
        variables = dict(WORK_DIR=str(self.work), TRANSLATED_REPORT=str(self.report),
                         ATTEMPT_ARCHIVE="archive", SOURCE_ROOT=str(self.work),
                         ATTEMPT_ID="attempt", FINDING_ID="finding")
        programs = []
        for side in cp.SIDES:
            src = self.work / (side + ".c")
            src.write_text("test")
            variables[side.upper() + "_PATH"] = str(src)
            binary = self.work / side / "plain"
            binary.parent.mkdir()
            binary.write_bytes(side.encode())
            cp.save(binary.parent / "binding.json", dict(input=cp.digest(src), report=cp.digest(self.report),
                                                         binary=cp.digest(binary)))
            programs.append(ProgramArtifact(side, str(binary), "executable", cp.digest(binary)))
        payload = ev._replace(self.specs["runtime_registry_template"], variables)
        registry = ev.validation_runtime_registry_from_dict(payload)
        artifact = TranslationArtifact("id", "model", "plan", "constraint", self.proof,
                                       PreservationMode.ARCHITECTURE_EQUIVALENT, "shell",
                                       "", "", "", (), "barrier", "x86")
        environment = TargetEnvironment("test", "rv64gc", "lp64d", "x86_64", "sysv_amd64",
                                        ("qemu",), ("native",), ("none",), "runtime", "loader")
        # Exercise the real scheduler with substituted external evidence providers.
        registry.layer_validators[ValidationLevel.L2] = lambda **kw: ValidationLayerResult(
            kw["level"], Status.VERIFIED, "compiler", "{}")

        def simulate(work, name, cmd):
            output = (b"bad" if name == "native" and wrong_output else b"result", b"")
            for ch, value in zip(("stdout", "stderr"), output):
                (work / (name + "." + ch)).write_bytes(value)
            return output

        with patch.object(cp.fence, "checked_scope", return_value=self.scope), \
             patch.object(cp.fence, "execute", side_effect=simulate), \
             patch.object(cp.fence, "execution_evidence", return_value={"method": "test"},
                          side_effect=subprocess.TimeoutExpired("qemu", 1) if timeout else None) as trace:
            result = run_translation_validation(artifact, *programs, load_validation_plan(self.plan),
                                                environment, registry)
            self.assertEqual(trace.call_count, int(not wrong_output))
            if trace.called:
                self.assertEqual(trace.call_args.args[3], (b"result", b""))
            return result

    def test_registered_layers(self):
        result = self.dispatch()
        self.assertEqual(result.status, Status.VERIFIED)
        self.assertEqual(result.completed_levels, tuple(ValidationLevel))
        layers = result.layer_results
        build = json.loads(layers[0].detail)
        trace = json.loads(layers[-1].detail)
        self.assertEqual(trace["requirementIdentity"], build["requirementIdentity"])
        self.assertEqual(trace["priorEvidence"], [x.evidence_identity for x in layers[:3]])

    def test_stop_at_mismatch(self):
        result = self.dispatch(True)
        self.assertEqual(result.status, Status.FAILED)
        self.assertEqual(result.layer_results[-1].level, ValidationLevel.L1)

    def test_standard_request_and_linkage(self):
        from types import SimpleNamespace
        from riscv2x86_py import l2_compiler_interface as interface
        from riscv2x86_py.schema import TranslationOutcome
        import contextlib

        root = self.work / "inputs"
        root.mkdir()
        source = root / "different_name.c"
        source.write_text("int main(void){return 0;}")
        payload = json.loads(self.report.read_text())
        finding = payload["findings"][0]
        finding.update(translationOutcome="emitted")
        finding["fragment"]["id"] = "id"
        self.report.write_text(json.dumps(payload))
        requirement = interface.requirements(payload)["requirements"][0]
        aid = requirement["findingId"]
        attempt = SimpleNamespace(finding_id=aid, fragment_id="id", artifact_id="attempt",
                                  translation_outcome=TranslationOutcome.EMITTED)
        artifact = TranslationArtifact("id", "model", "plan", "constraint", self.proof,
                                       PreservationMode.ARCHITECTURE_EQUIVALENT, "shell",
                                       "", "", "", (), "barrier", "x86")

        def stage(**kwargs):
            dest = kwargs["staging_root"]
            shutil.copytree(root, dest)
            return SimpleNamespace(manifest_id="manifest")

        def build(command, cwd, timeout, phase):
            binary = Path(command[-1])
            binary.write_bytes(phase.encode())
            cp.save(binary.parent / "binding.json", dict(input=cp.digest(command[-3]),
                                                         report=cp.digest(command[-2]), binary=cp.digest(binary)))
            return ev.CommandRecord(phase, command, 0, "", "", False, Status.VERIFIED, timeout, 0)

        def output(work, name, command):
            for ch in ("stdout", "stderr"):
                (work / (name + "." + ch)).write_bytes(b"")
            return b"", b""

        def compiler(**kw):
            data = dict(schemaVersion=interface.RESULT, findingId=aid, status="verified",
                        requirementIdentity=requirement["requirementIdentity"], checks=[], reasonCodes=[])
            return ValidationLayerResult(kw["level"], Status.VERIFIED, interface.identity(data),
                                         json.dumps(data))

        original = ev.run_evaluation
        with contextlib.ExitStack() as stack:
            for key, value in dict(load_translation_attempt_archive=SimpleNamespace(attempts=[attempt]),
                                   materialize_candidate_tree=stage, verify_candidate_artifact_manifest=None,
                                   artifacts_from_report={aid: artifact}).items():
                stack.enter_context(patch.object(ev, key, **(
                    {"side_effect": value} if callable(value) else {"return_value": value})))
            stack.enter_context(patch.object(ev, "run_evaluation", side_effect=lambda *a, **kw:
                original(*a, **kw, command_executor=build)))
            stack.enter_context(patch.object(interface, "factory", return_value=compiler))
            stack.enter_context(patch.object(cp.fence, "checked_scope", return_value=self.scope))
            stack.enter_context(patch.object(cp.fence, "execute", side_effect=output))
            stack.enter_context(patch.object(cp.fence, "execution_evidence", return_value={"method": "test"}))
            result = cp.evaluate_staged(source, self.work, "clang", "/")
        self.assertEqual(result["status"], "verified", result["attempts"])
        self.assertEqual(result["attempts"][0]["validation"]["completedLevels"], ["L0", "L1", "L2", "L3"])

    def test_inventory_declaration_only_for_standalone_main(self):
        from riscv2x86_py import automatic_batch_cli as auto
        src = self.work / "source"
        src.mkdir()
        (src / "unknown_name.c").write_text("int main(void){return 0;}")
        for i, (declared, main) in enumerate(((True, True), (False, True), (True, False))):
            inventory = self.work / str(i)
            with patch.object(auto, "inspect_entry_points", return_value=(main, ())), \
                 patch.object(auto, "_sysroot", return_value="/rootfs"):
                auto.prepare_automatic_inventory(src, inventory, frontend=sys.executable,
                                                 closed_program=declared)
            requests = [json.loads(p.read_text()) for p in (inventory / "cases").rglob("*.json")]
            commands = [r["request"]["translationCommand"] for r in requests
                        if isinstance(r, dict) and "request" in r]
            self.assertEqual(len(commands), 1)
            self.assertEqual("--closed-program" in commands[0], declared and main)

    def test_classification_precedes_execution(self):
        from riscv2x86_py.l3_intent_requirements import classify_l3_requirements as classify
        from riscv2x86_py.closed_program_intent import checked_row
        report = json.loads(self.report.read_bytes())
        manifest = classify(report).to_dict()
        row = checked_row(report, manifest)
        self.assertEqual(row["eligibilityStatus"], "eligible")
        self.assertEqual(row["disposition"], "not_run")
        self.assertEqual(row["intentKind"], "execution_mechanism")
        for key in ("proofIdentity", "sourceFragmentId", "constraintsId", "proofStatus"):
            broken = json.loads(self.report.read_bytes())
            broken["findings"][0]["approvalArtifact"][key] = "changed"
            self.assertEqual(classify(broken).requirements[0]["eligibilityStatus"], "inconclusive")
        report["findings"][0]["machineCodeHex"] = "0f002003"
        with self.assertRaises(ValueError):
            checked_row(report, manifest)

    def test_attempt_counts_independent_of_success(self):
        from riscv2x86_py.l3_coverage import summarize_l3_case
        from riscv2x86_py.l3_intent_requirements import classify_l3_requirements
        manifest = classify_l3_requirements(json.loads(self.report.read_bytes())).to_dict()
        evaluation = dict(validationPlan=dict(experimentContractId=cp.CONTRACT),
                          translationEvaluationLink=dict(l3Requirements=manifest))
        counts = summarize_l3_case(evaluation, [])["counts"]
        self.assertEqual((counts["eligibility"], counts["notRun"], counts["attempted"]), (1, 1, 0))
        result = self.dispatch(timeout=True)
        self.assertEqual(result.status, Status.INCONCLUSIVE)
        layers = [dict(level=x.level.value, detail=x.detail, status=x.status.value,
                       evidenceIdentity=x.evidence_identity) for x in result.layer_results]
        evaluation["attempts"] = [dict(fragmentId="id", validation=dict(layers=layers))]
        coverage = summarize_l3_case(evaluation, [])
        self.assertEqual(coverage["eligibilityCounts"], {"eligible": 1})
        self.assertEqual(coverage["providerInvocationCounts"], {"automatic": 1})
        counts = coverage["counts"]
        self.assertEqual((counts["attempted"], counts["inconclusive"], counts["notRun"]), (1, 1, 0))
        self.assertEqual(counts["completeExecution"], 0)
        data = json.loads(layers[-1]["detail"])
        data["executionIdentity"] = cp.identity("other")
        layers[-1].update(detail=json.dumps(data), evidenceIdentity=cp.identity(data))
        with self.assertRaises(ValueError):
            summarize_l3_case(evaluation, [])

    def test_batch_audit_does_not_reclassify(self):
        from riscv2x86_py import batch_evaluation_cli as batch, closed_program_evidence as evidence
        from riscv2x86_py.l3_intent_requirements import classify_l3_requirements
        manifest = classify_l3_requirements(json.loads(self.report.read_bytes())).to_dict()
        result = self.dispatch()
        layers = [dict(level=x.level.value, status=x.status.value, detail=x.detail,
                       evidenceIdentity=x.evidence_identity) for x in result.layer_results]
        evaluation = dict(status="verified", validationPlan=dict(experimentContractId=cp.CONTRACT),
                          translationEvaluationLink=dict(l3Requirements=manifest),
                          attempts=[dict(fragmentId="id", translationOutcome="emitted",
                                         validation=dict(layers=layers))])
        for name, error in (("accepted", None), ("corrupted", ValueError("trace-digest"))):
            case = dict(caseId=name, descriptor=str(self.report), request={}, category="automatic",
                        descriptorIdentity="descriptor")
            with patch.object(batch, "evaluation_request_from_dict"), \
                 patch.object(batch, "run_evaluation", return_value=evaluation), \
                 patch.object(batch, "persist_evaluation_result"), \
                 patch.object(batch, "_l2_coverage_diagnostics", return_value={}), \
                 patch.object(evidence, "audit", side_effect=error,
                              return_value=dict(claimScope="bounded_closed_program_fence")):
                summary = batch._run_case(case, self.work)
            coverage = summary["l3Coverage"]
            self.assertEqual(coverage["eligibilityCounts"], {"eligible": 1})
            self.assertEqual(coverage["counts"]["attempted"], 1)
            self.assertEqual(coverage["counts"]["notRun"], 0)
            self.assertEqual(coverage["counts"]["completeExecution"], int(not error))
            self.assertEqual(coverage["counts"]["boundedFenceIntentVerified"], int(not error))
            self.assertEqual(coverage["counts"]["inconclusive"], int(bool(error)))
            self.assertEqual(summary["status"], "inconclusive" if error else "verified")
