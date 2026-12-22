"""Operand-free statements still have a compiler visibility obligation."""
import unittest
from types import SimpleNamespace as NS

from riscv2x86_py import l2_static_contract as static
from riscv2x86_py.compiler_fragment_closure import CLOSED_COMPILER_FRAGMENT_SCHEMA
from riscv2x86_py.l2_effect_proof import identity
from riscv2x86_py.phase6f_renderer import GnuInlineAsmRecipe, GnuAsmNode, _serialize_asm
from riscv2x86_py.translate import _approval_digest


class VisibilityTests(unittest.TestCase):
    def setUp(self):
        candidate = dict(schemaVersion=CLOSED_COMPILER_FRAGMENT_SCHEMA, complete=True,
                         compilerStructureComplete=True, operandClassificationComplete=True,
                         downstreamUseEnumerationComplete=True, operandBindings=[],
                         candidateIdentity="candidate", closureProvenance=dict(
                             compilerCandidateIdentity="candidate", frontendFragmentIdentity="frag",
                             producerIdentities=["clang-json-ast.compiler-value-flow.v2",
                                                 "clang-tooling.gnu-inline-asm-fragment.v1"]))
        candidate["closureIdentity"] = identity(candidate)
        authority = dict(candidate=candidate, sourceDigest="src", fragmentId="frag")
        authority["authorityIdentity"] = identity(authority)
        self.fragment = NS(id="frag", inputs=[], outputs=[], clobbers=[], isVolatile=True,
                           rawAsmText="c.nop", hasAsmGoto=False, hasExternalControlFlow=False,
                           compilerFragmentAuthority=authority, compilerFragmentJoin=dict(
                               fragmentId="frag", disposition="matched", candidateIdentity="candidate",
                               closureIdentity=candidate["closureIdentity"]))
        self.source = NS(operands=NS(complete=True, operands=[]),
                         control_flow=NS(cfg_ok=True, has_unknown_target=False),
                         shell=NS(is_volatile=True, has_memory_clobber=False, has_cc_clobber=False,
                                  asm_goto_fallthrough_continuation_id=""))
        self.target = NS(operand_constraints=[], preserve_volatile=True,
                         memory_constraint=NS(requires_memory_clobber=False), preserve_cc_clobber=False,
                         control_flow_constraint=NS(preserve_control_flow=False),
                         c_expression_constraint=None, c_builtin_constraint=None,
                         structured_control_flow_contract=None, x86_atomic_contract=None,
                         lrsc_sequence_contract=None)
        self.renderer = NS(contracts_by_plan_id={"p": NS(payload=GnuInlineAsmRecipe("nop", (), ()))})
        self.text = _serialize_asm(GnuAsmNode("nop", True, (), (), ()), is_goto=False)
        self.shell = NS(operand_modes=[], tied_operands=[], early_clobbers=[], constraints=[])

    def stage(self):
        approval = dict(sourceFragmentId="frag", sourceModelId="m", planId="p", constraintsId="c",
                        rendererContractId="r", proofStatus="approved", replacementKind="gnu_inline_asm",
                        sourceSliceDigest=_approval_digest(self.fragment.rawAsmText),
                        replacementDigest=_approval_digest(self.text), shellSemanticsPreserved=True)
        static.stage(self.source, self.target, self.renderer, approval, self.fragment)
        return approval

    def replay(self):
        approval = static.finalize(self.stage(), self.fragment,
                                   '__asm__ volatile ("' + self.fragment.rawAsmText + '");', self.text)
        key = static.replay(vars(self.fragment), approval, "src", self.shell, replacement=self.text)
        self.assertEqual(key, approval[static.FIELD]["contractIdentity"])

    def test_bound_visibility(self):
        for spelling in ("nop", "c.nop"):
            self.fragment.rawAsmText = spelling
            self.replay()

    def test_fence_excluded(self):
        self.source.memory = NS(has_memory_barrier=True)
        self.assertNotIn(static.DRAFT, self.stage())

    def test_missing_authority(self):
        self.fragment.compilerFragmentAuthority = None
        with self.assertRaisesRegex(ValueError, "authority-missing"):
            self.stage()

    def test_stale_closure(self):
        self.fragment.compilerFragmentAuthority["sourceDigest"] = "changed"
        with self.assertRaises(ValueError):
            self.replay()

    def test_changed_statement_even_with_updated_digest(self):
        for self.text in ("", _serialize_asm(GnuAsmNode("nop", False, (), (), ()), is_goto=False)):
            with self.assertRaisesRegex(ValueError, "visibility-replacement"):
                self.replay()

    def test_hidden_operands(self):
        self.renderer.contracts_by_plan_id["p"].payload = GnuInlineAsmRecipe("nop", (), (0,))
        with self.assertRaises(ValueError):
            self.replay()

    def test_missing_memory_clobber(self):
        self.fragment.clobbers = ["memory"]
        self.source.shell.has_memory_clobber = True
        with self.assertRaisesRegex(ValueError, "visibility-clobbers"):
            self.replay()
