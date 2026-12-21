"""Exercise the automatic compiler join independently of harness eligibility."""
import json
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from riscv2x86_py import automatic_translation_command as command
from riscv2x86_py.automatic_batch_cli import entry_points_from_ast
from riscv2x86_py.fence_context import try_bind_context
from riscv2x86_py.l3_trace_support import digest

ASM = '__asm__ volatile ("fence rw,r" ::: "memory");'
FLAGS = ("--target=riscv64-linux-gnu", "-march=rv64gc", "-mabi=lp64d", "-std=gnu11")


class CompilerBinding(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "program.c"
        self.raw = self.source.with_suffix(".json")

    def input(self, prefix):
        owner = "main" if "main" in prefix else "inner"
        body = prefix + ASM + "return 0;}"
        if owner != "main":
            body += "int main(void){return inner();}"
        self.source.write_text(body)
        begin = len(prefix)
        end = begin + len(ASM)
        fragment = dict(id=f"{self.source}:1:{begin+1}", fileName=str(self.source),
                        inputs=[], outputs=[], enclosingFunction=owner,
                        beginOffset=begin, endOffset=end, rawAsmText="fence rw,r")
        finding = dict(fragment=fragment, rawSourceText=ASM, fileName=str(self.source),
                       rewriteBeginOffset=begin, rewriteEndOffset=end, hasRewriteRange=True)
        self.raw.write_text(json.dumps(dict(findings=[finding])))
        node = dict(kind="GCCAsmStmt", range=dict(begin=dict(offset=begin, tokLen=7),
                                                 end=dict(offset=end-2, tokLen=1)))
        fn = dict(kind="FunctionDecl", name=owner, type={"qualType": "int (void)"},
                  range=dict(begin=dict(offset=0), end=dict(offset=end+9, tokLen=1)),
                  inner=[dict(kind="CompoundStmt", inner=[node])])
        if prefix.startswith("static"):
            fn["storageClass"] = "static"
        tree = dict(kind="TranslationUnitDecl", inner=[fn])
        if owner != "main":
            tree["inner"].append(dict(kind="FunctionDecl", name="main", type={"qualType": "int (void)"},
                                      inner=[dict(kind="CompoundStmt")]))
        return tree

    def join(self, functions):
        command._inject_compiler_fragment_authority(self.raw, self.source, functions,
                                                    source_bytes=self.source.read_bytes())
        return json.loads(self.raw.read_text())["findings"][0]

    def test_owner_export(self):
        for prefix in ("static int inner(void){", "int main(void){", "int inner(void){"):
            with self.subTest(prefix=prefix):
                tree = self.input(prefix)
                _, entries = entry_points_from_ast(tree, self.source)
                self.assertEqual(len(entries), int(prefix.startswith("int inner")))
                with patch("riscv2x86_py.automatic_batch_cli.subprocess.run",
                           return_value=NS(returncode=0, stdout=json.dumps(tree))):
                    functions = command.translation_functions(self.source, FLAGS)
                finding = self.join(functions)
                self.assertEqual(finding["sourceDigest"], digest(self.source))
                self.assertEqual(finding["fragment"]["compilerFragmentJoin"]["disposition"], "matched")

    def test_digest_is_not_approval(self):
        self.input("static int inner(void){")
        f = NS(**self.join(()))
        self.assertEqual(f.sourceDigest, digest(self.source))
        f.fragment = NS(**f.fragment)
        diagnostic = {}
        self.assertIsNone(try_bind_context(self.source, f, "clang", "/", bytes.fromhex("0f002003"),
                                          diagnostic=diagnostic))
        self.assertEqual(diagnostic["status"], "fragment_binding_missing")

    def test_stale_file_and_wrong_slice(self):
        self.input("int main(void){")
        data = self.source.read_bytes()
        finding = json.loads(self.raw.read_text())["findings"][0]
        finding["sourceDigest"] = "wrong"
        with self.assertRaisesRegex(ValueError, "digest-mismatch"):
            command.bind_source_identity([finding], self.source, data)
        del finding["sourceDigest"]
        finding["rewriteBeginOffset"] += 1
        command.bind_source_identity([finding], self.source, data)
        self.assertNotIn("sourceDigest", finding)
        self.source.write_bytes(data + b" ")
        with self.assertRaisesRegex(ValueError, "source-changed"):
            command._inject_compiler_fragment_authority(self.raw, self.source, (), source_bytes=data)

    @unittest.skipUnless(shutil.which("clang"), "requires Clang AST")
    def test_real_closed_owner(self):
        self.input("static int inner(void){")
        f = NS(**self.join(command.translation_functions(self.source, FLAGS)))
        f.fragment = NS(**f.fragment)
        info = {}
        proof = try_bind_context(self.source, f, "clang", "/usr/riscv64-linux-gnu",
                                 bytes.fromhex("0f002003"), diagnostic=info)
        self.assertIsNotNone(proof, info)

    def test_approval_diagnostics(self):
        tree = self.input("static int inner(void){")
        functions = entry_points_from_ast(tree, self.source, translation_only=True)[1]
        f = NS(**self.join(functions))
        f.fragment = NS(**f.fragment)
        for failure, expected in ((ValueError("fence.context.unknown-external-effect:signal"), "context_unproved"),
                                  (OSError("missing tool"), "analysis_error")):
            info = {}
            with patch("riscv2x86_py.fence_context.inspect_program", side_effect=failure):
                self.assertIsNone(try_bind_context(self.source, f, "clang", "/", bytes.fromhex("0f002003"),
                                                   diagnostic=info))
            self.assertEqual(info["status"], expected)
        self.source.write_text("changed")
        info = {}
        self.assertIsNone(try_bind_context(self.source, f, "clang", "/", bytes.fromhex("0f002003"),
                                          diagnostic=info))
        self.assertEqual(info["status"], "source_binding_invalid")
