import json
from dataclasses import make_dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as NS
import unittest

from riscv2x86_py import l2_static_contract as static
from riscv2x86_py import l2_compiler_interface as interface
from riscv2x86_py.compiler_fragment_closure import CLOSED_COMPILER_FRAGMENT_SCHEMA
from riscv2x86_py.l2_effect_proof import identity


class StaticInterfaceTests(unittest.TestCase):
    def setUp(self):
        self.fragment = dict(id="frag", outputs=[dict(constraint="=&r", exprText="out")],
                             inputs=[dict(constraint="0", exprText="old")],
                             clobbers=["memory"], isVolatile=True)
        self.bindings = [dict(operandIndex=i, valueNodeIdentity=str(i), declarationIdentity=str(i),
                              widthBits=64, signedness="unsigned", access=mode, complete=True)
                         for i, mode in enumerate(("output", "input"))]
        candidate = dict(schemaVersion=CLOSED_COMPILER_FRAGMENT_SCHEMA, complete=True,
                         compilerStructureComplete=True, operandClassificationComplete=True,
                         downstreamUseEnumerationComplete=True, operandBindings=self.bindings,
                         candidateIdentity="candidate", closureProvenance=dict(
                             compilerCandidateIdentity="candidate", frontendFragmentIdentity="frag",
                             producerIdentities=["clang-json-ast.compiler-value-flow.v2",
                                                 "clang-tooling.gnu-inline-asm-fragment.v1"]))
        candidate["closureIdentity"] = identity(candidate)
        authority = dict(candidate=candidate, sourceDigest="src", fragmentId="frag")
        authority["authorityIdentity"] = identity(authority)
        self.fragment.update(compilerFragmentAuthority=authority, compilerFragmentJoin=dict(
            fragmentId="frag", disposition="matched", candidateIdentity="candidate",
            closureIdentity=candidate["closureIdentity"]))
        ops = [NS(source_operand_index=i, access=NS(value=b["access"]), early_clobber=i == 0,
                  tied_to_source_operand_index=None if not i else 0,
                  width_bits=64, signedness=NS(value="unsigned"))
               for i, b in enumerate(self.bindings)]
        source = NS(operands=NS(complete=True, operands=ops), shell=NS(is_volatile=True,
                    has_memory_clobber=True, has_cc_clobber=False, asm_goto_fallthrough_continuation_id=""))
        target = NS(operand_constraints=[NS(**vars(op), role=op.access, required_width_bits=64,
                    required_signedness=op.signedness, allowed_classes=[NS(value="general_register")],
                    gnu_constraint_body="r") for op in ops], preserve_volatile=True,
                    memory_constraint=NS(requires_memory_clobber=True), preserve_cc_clobber=False,
                    control_flow_constraint=NS(preserve_control_flow=False),
                    c_expression_constraint=None, c_builtin_constraint=None,
                    structured_control_flow_contract=None, x86_atomic_contract=None,
                    lrsc_sequence_contract=None)
        renderer = NS(contracts_by_plan_id={"plan": NS(payload=NS(output_operand_indexes=[0], input_operand_indexes=[1]))}, operand_bindings={0:"out",1:"old"})
        self.approval = dict(sourceFragmentId="frag", sourceModelId="model", planId="plan",
                             constraintsId="constraints", rendererContractId="renderer",
                             sourceSliceDigest="slice", replacementDigest="replacement",
                             shellSemanticsPreserved=True)
        self.models = (source, target, renderer)
        self.contract = static.export(*self.models, self.approval, NS(**self.fragment))
        self.approval[static.FIELD] = self.contract
        self.shell = NS(operand_modes=["0:output","1:input"], tied_operands=["1:0"], early_clobbers=[0],
                        constraints=["0:general_register:r", "1:general_register:r"])

    def replay(self):
        return static.replay(self.fragment, self.approval, "src", self.shell)

    def test_no_runtime_observation_needed(self):
        self.assertEqual(self.replay(), self.contract["contractIdentity"])

    def test_source_closure_and_approval(self):
        with self.assertRaises(ValueError):
            static.replay(self.fragment, self.approval, "stale", self.shell)
        self.bindings[0]["widthBits"] = 32
        with self.assertRaises(ValueError):
            self.replay()

    def test_replacement_cannot_be_substituted(self):
        self.approval["replacementDigest"] = "different"
        with self.assertRaises(ValueError):
            self.replay()

    def test_constraints_and_binding(self):
        for field, value in (("constraint","=r"), ("exprText","another")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                static.check_operands(dict(self.fragment, outputs=[dict(self.fragment["outputs"][0],
                    **{field:value})]), self.contract, self.bindings)
        self.fragment["inputs"][0]["constraint"] = "r"
        with self.assertRaises(ValueError):
            self.replay()

    def test_target_mismatch(self):
        for key, value in (("width",32), ("sign","signed"), ("early",False), ("access","input")):
            dest = [dict(self.contract["target"][0], **{key:value}), self.contract["target"][1]]
            with self.subTest(key=key), self.assertRaises(ValueError):
                static.check_operands(self.fragment, dict(self.contract,target=dest), self.bindings)

    def test_renderer_must_consume_bound_operands(self):
        with self.assertRaises(ValueError):
            static.check_operands(self.fragment, dict(self.contract, gnuInputs=[]), self.bindings)

    def test_clobber_and_proof(self):
        self.fragment["clobbers"] = []
        with self.assertRaises(ValueError):
            self.replay()
        self.fragment["clobbers"] = ["memory"]
        self.shell.tied_operands = []
        with self.assertRaises(ValueError):
            self.replay()

    def test_continuation(self):
        fragment = dict(hasAsmGoto=True, gotoLabels=["slow"], asmGotoControlFlowComplete=True,
            asmGotoFallthroughContinuationId="next", asmGotoSuccessorContinuationIds=["next","exit"],
            gotoEdges=[dict(cLabel="slow", targetContinuationId="exit")])
        contract = dict(labels=[["slow","exit"]], fallthrough="next")
        static.check_control(fragment, contract)
        for key, value in (("labels",[["slow","wrong"]]),("fallthrough","exit")):
            with self.assertRaises(ValueError):
                static.check_control(fragment, dict(contract,**{key:value}))

    def test_automatic_resolution_before_execution(self):
        Request = make_dataclass("Request", ["runtime_registry_template","translation_command",
                                           "translation_artifacts","validation_unit"])
        providers = []
        registry = {"validators":{"L2":{"type":"requirement-driven","config":{"providers":providers}}}}
        request = Request(registry, ("riscv2x86_py.automatic_translation_command",), {}, "program")
        with TemporaryDirectory() as root:
            path = Path(root)/"report.json"
            for pattern in sorted(interface.STATIC_PATTERNS | {"privileged_read","unknown","fence"}):
                path.write_text(json.dumps({"findings":[dict(translationOutcome="emitted",
                                approvalArtifact=dict(l2PatternKind=pattern))]}))
                actual = interface.resolve_automatic(request,path)
                self.assertEqual(interface.enabled(actual), pattern in interface.STATIC_PATTERNS)
            path.write_text(json.dumps({"findings":[dict(translationOutcome="emitted",
                            approvalArtifact=dict(l2PatternKind="scalar"))]}))
            providers.append({"bindingKind":"explicit"})
            self.assertIs(interface.resolve_automatic(request,path),request)

    def draft(self, template="add %0,%0,%1", replacement="translated"):
        from riscv2x86_py.translate import _approval_digest
        fragment = NS(**self.fragment, rawAsmText=template)
        approval = dict(self.approval)
        approval.pop(static.FIELD)
        approval.update(sourceSliceDigest=_approval_digest(template),
                        replacementDigest=_approval_digest(replacement))
        approval[static.DRAFT] = static.export(*self.models, approval, fragment)
        return approval, fragment

    def frame_fixture(self, width=32, signed=True):
        from riscv2x86_py.l2_private_frame import SCALAR
        from riscv2x86_py.phase6f_renderer import VirtualPrivateFrameRecipe, render_scalar_frame
        from riscv2x86_py.virtual_private_frame import (TargetVirtualPrivateFrameAccess,
                                                       TargetVirtualPrivateFrameConstraint)
        from riscv2x86_py.source_model import SourcePrivateFrameAccess, SourceVirtualPrivateFrameModel
        from riscv2x86_py.pcode_ir import StackAccessKind
        source, target, renderer = self.models
        self.fragment.update(isVolatile=False, clobbers=[])
        self.fragment["inputs"][0]["constraint"] = "r"
        source.shell.is_volatile = source.shell.has_memory_clobber = False
        source.operands.operands[1].tied_to_source_operand_index = None
        self.shell.tied_operands = self.shell.constraints = []
        target.operand_constraints = []
        accesses = tuple(SourcePrivateFrameAccess(
            16, i + 1, -8, 8, width, width // 8, kind, signed if i else None,
            1 - i, bool(i), True) for i, kind in enumerate((StackAccessKind.STORE, StackAccessKind.LOAD)))
        private = SourceVirtualPrivateFrameModel(16, 16, -16, 0, accesses, True, True, True, True, True, True)
        source.stack_frame = NS(virtual_private_frame=private, virtual_private_frame_eligible=True,
                                scalar_effects_closed=True, net_stack_delta_bytes=0)
        target.virtual_private_frame_constraint = TargetVirtualPrivateFrameConstraint(
            16, 16, tuple(TargetVirtualPrivateFrameAccess(
                a.source_block_address, a.source_operation_index, a.virtual_offset_bytes,
                a.width_bits, a.access, a.value_operand_index, a.signed_load) for a in accesses),
            scalar_effects_closed=True)
        renderer.contracts_by_plan_id["plan"].payload = VirtualPrivateFrameRecipe(
            SCALAR, 16, 16, required_header="", bound_scalar_storage=True)
        self.approval.update(replacementKind="virtual_private_frame", rendererSemanticContractId=SCALAR,
                             proofStatus="approved", architectureSemanticsPreserved=True)
        return render_scalar_frame("__rv2x86_frame", 16, 16, 8, width, signed, "out", "old")

    def test_frame_static_replay(self):
        for width, signed in ((32, True), (32, False), (64, False)):
            replacement = self.frame_fixture(width, signed)
            draft, frag = self.draft("frame", replacement)
            final = static.finalize(draft, frag, "source", replacement)
            self.assertEqual(static.replay(self.fragment, final, "src", self.shell,
                                           replacement=replacement), final[static.FIELD]["contractIdentity"])
            with self.assertRaisesRegex(ValueError, "frame-replacement"):
                static.replay(self.fragment, final, "src", self.shell,
                              replacement=replacement.replace("(old)", "(out)"))

    def test_frame_requires_matching_target_and_closed_source(self):
        from dataclasses import replace
        replacement = self.frame_fixture()
        source, target, _ = self.models
        original = target.virtual_private_frame_constraint
        store, load = original.accesses
        for changed in (replace(load, signed_load=False), replace(load, byte_offset=12),
                        replace(load, value_operand_index=1), replace(load, width_bits=64)):
            target.virtual_private_frame_constraint = replace(original, accesses=(store, changed))
            with self.assertRaisesRegex(ValueError, "frame-layout"):
                self.draft("frame", replacement)
        target.virtual_private_frame_constraint = original
        source.stack_frame.net_stack_delta_bytes = 16
        with self.assertRaisesRegex(ValueError, "frame-source"):
            self.draft("frame", replacement)

    def test_frame_structured_flag_is_insufficient(self):
        replacement = self.frame_fixture()
        draft, frag = self.draft("frame", replacement)
        final = static.finalize(draft, frag, "source", replacement)
        contract = final[static.FIELD]
        contract.pop("privateFrame")
        contract["structured"] = True
        contract.pop("contractIdentity")
        contract["contractIdentity"] = identity(contract)
        with self.assertRaisesRegex(ValueError, "frame-layout"):
            static.replay(self.fragment, final, "src", self.shell, replacement=replacement)

    def test_template_to_source_finalization(self):
        from riscv2x86_py.translate import _approval_digest
        draft, frag = self.draft()
        snapshot = json.dumps(draft, sort_keys=True)
        identities = set()
        for prefix in ("asm", "__asm__"):
            source = prefix + ' volatile ("add %0,%0,%1" : "=&r"(out) : "0"(old) : "memory");'
            final = static.finalize(draft, frag, source, "translated")
            self.assertNotIn(static.DRAFT, final)
            self.assertEqual(final["sourceSliceDigest"], _approval_digest(source))
            self.assertEqual(final[static.FIELD]["binding"], static._binding(final))
            identities.add(static.replay(self.fragment, final, "src", self.shell))
            with self.assertRaisesRegex(ValueError, "already-finalized"):
                static.finalize(final, frag, "different", "translated")
        self.assertEqual(len(identities), 2)
        self.assertEqual(json.dumps(draft, sort_keys=True), snapshot)

    def test_draft_tampering_is_not_repaired(self):
        draft, frag = self.draft()
        for field, code in (("planId", "approval-binding-mismatch"),
                            ("sourceSliceDigest", "source-slice-binding-mismatch"),
                            ("replacementDigest", "replacement-binding-mismatch")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, code):
                static.finalize(dict(draft, **{field:"changed"}), frag, "source", "translated")
        with self.assertRaisesRegex(ValueError, "replacement-binding-mismatch"):
            static.finalize(draft, frag, "source", "wrong")
        with self.assertRaisesRegex(ValueError, "unfinalized-contract"):
            static.replay(self.fragment, draft, "src", self.shell)
        draft[static.DRAFT]["complete"] = False
        with self.assertRaisesRegex(ValueError, "contract-identity-mismatch"):
            static.finalize(draft, frag, "source", "translated")

    def test_failed_finding_does_not_contaminate_next_fragment(self):
        draft, frag = self.draft()
        rejected = static.finalize_finding(draft, frag, "source", "changed")
        self.assertNotIn(static.FIELD, rejected)
        self.assertNotIn(static.DRAFT, rejected)
        self.assertEqual(rejected["interfaceDiagnostic"], "l2.interface.replacement-binding-mismatch")
        accepted = static.finalize_finding(draft, frag, "source", "translated")
        self.assertIn(static.FIELD, accepted)
        self.assertNotIn("interfaceDiagnostic", accepted)

    def test_cross_fragment_and_empty_source(self):
        draft, frag = self.draft()
        with self.assertRaisesRegex(ValueError, "source-slice-binding-mismatch"):
            static.finalize(draft, frag, "", "translated")
        frag.id = "other"
        with self.assertRaisesRegex(ValueError, "approval-binding-mismatch"):
            static.finalize(draft, frag, "source", "translated")

    def test_replay_diagnostics(self):
        for key, value, code in (("schemaVersion", "other", "contract-schema-mismatch"),
                                 ("contractIdentity", "wrong", "contract-identity-mismatch")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, code):
                static.replay(self.fragment, dict(self.approval, **{
                    static.FIELD:dict(self.contract, **{key:value})}), "src", self.shell)
        for key, value, code in (("planId", "", "binding-incomplete"),
                                 ("constraintsId", "wrong", "approval-binding-mismatch"),
                                 ("sourceSliceDigest", "wrong", "source-slice-binding-mismatch"),
                                 ("replacementDigest", "wrong", "replacement-binding-mismatch")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, code):
                static.replay(self.fragment, dict(self.approval, **{key:value}), "src", self.shell)

    def test_without_interface_draft(self):
        from riscv2x86_py.translate import _approval_digest
        original = dict(proofStatus="approved", sourceSliceDigest="template")
        result = static.finalize(original, None, "full statement", "")
        self.assertEqual(result, dict(original, sourceSliceDigest=_approval_digest("full statement")))

    def test_materialized_interface_and_batch_audit(self):
        from unittest.mock import patch
        from riscv2x86_py.translate import _approval_digest
        from riscv2x86_py.l2_effect_proof import ShellRelationFact, L2_EFFECT_PROOF_SCHEMA
        from riscv2x86_py.schema import TranslationOutcome
        source = '__asm__ volatile ("" : "=&r"(out) : "0"(old) : "memory");'
        replacement = '__asm__ volatile ("" : "=&r"(out) : "0"(old) : "memory", "cc");'
        before = interface._digest_bytes(source.encode())
        after = interface._digest_bytes(replacement.encode())
        authority = self.fragment["compilerFragmentAuthority"]
        authority.pop("authorityIdentity")
        authority["sourceDigest"] = before
        authority["authorityIdentity"] = identity(authority)
        draft, fragment = self.draft(template="", replacement=replacement)
        draft.update(proofStatus="approved", rendererId="renderer", rendererVersion="1",
                     rendererContractIdentity="renderer-identity")
        approval = static.finalize_finding(draft, fragment, source, replacement)
        relation = ShellRelationFact(**vars(self.shell), memory_clobber_preserved=True,
            cc_clobber_preserved=True, volatile_placement_preserved=True, continuation_preserved=True,
            compiler_visibility_preserved=True, complete=True)
        facts = dict(schemaVersion=L2_EFFECT_PROOF_SCHEMA, fragmentId="frag", proofIdentity="proof",
                     planIdentity="plan", constraintIdentity="constraints",
                     rendererContractIdentity="renderer-identity", shellRelation=relation.to_dict())
        approval["l2EffectProofFacts"] = dict(facts, factsIdentity=identity(facts))
        finding = dict(translationOutcome="emitted", fragment=self.fragment, approvalArtifact=approval,
                       rawSourceText=source, sourceDigest=before, rewriteBeginOffset=0, rewriteEndOffset=len(source))
        report = dict(findings=[finding])
        fid = "finding:0:frag"
        attempt = NS(artifact_id="attempt", finding_id=fid, fragment_id="frag",
            evaluation_binding_complete=True, source_model_id="model", plan_id="plan",
            constraints_id="constraints", renderer_id="renderer", renderer_version="1",
            target_environment_id="", renderer_contract_id="renderer",
            translation_outcome=TranslationOutcome.EMITTED, l2_authority_identity="",
            effect_relation_set_identity="", l2_authority_complete=False, proof_binding_identity="proof",
            candidate_kind="asm", candidate_route="phase6f_rendered",
            candidate_replacement=replacement, candidate_replacement_digest=after)
        artifact = interface.translation_artifact_from_approval(attempt, approval)
        edit = NS(relative_path="input.c", begin_offset=0, end_offset=len(source),
                  attempt_artifact_id="attempt", finding_id=fid, candidate_replacement_digest=after,
                  source_slice_digest=before, required_headers=(), before_file_digest=before,
                  after_file_digest=after)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"input.c").write_text(source)
            (root/"candidate-staging").mkdir()
            staged = root/"candidate-staging"/"input.c"
            staged.write_text(replacement)
            path = root/"report.json"
            path.write_text(json.dumps(report))
            manifest = NS(edits=[edit], manifest_id="manifest", attempt_archive_id="archive",
                          translated_report_digest=interface._digest_bytes(path.read_bytes()))
            validate = interface.factory(dict(workDirectory=directory, reportPath=str(path),
                sourceRoot=directory, archivePath="archive", attemptId="attempt", findingId=fid))
            with patch.object(interface,"load_translation_attempt_archive",
                              return_value=NS(archive_id="archive", attempts=[attempt])), \
                 patch.object(interface,"load_candidate_artifact_manifest",return_value=manifest):
                result = validate(level=interface.ValidationLevel.L2, translation_artifact=artifact)
                self.assertEqual(result.status.value, "verified", result.detail)
                layer = dict(level="L2", status="verified", evidenceIdentity=result.evidence_identity,
                             detail=result.detail)
                batch = dict(candidateManifestId="manifest", attempts=[dict(findingId=fid,
                             attemptArtifactId="attempt", validation=dict(layers=[layer]))])
                rows = interface.requirements(report)["requirements"]
                self.assertEqual(interface.audit_checks(batch,rows)["verified"],2)
                from riscv2x86_py.l2_evidence_reader import read_static_l2_checks
                batch["translationEvaluationLink"] = {"l2Requirements": interface.requirements(report)}
                self.assertEqual(read_static_l2_checks(batch)["verified"], 2)
                layer["evidenceIdentity"] = "invalid"
                with self.assertRaisesRegex(ValueError, "L2_STATIC_EVIDENCE_INVALID"):
                    read_static_l2_checks(batch)
                staged.write_text(source)
                invalid = validate(level=interface.ValidationLevel.L2, translation_artifact=artifact)
                self.assertEqual(invalid.status.value,"inconclusive")
