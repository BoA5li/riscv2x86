import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from riscv2x86_py import closed_program_evidence as audit
from riscv2x86_py import l2_compiler_interface as interface
from riscv2x86_py.batch_evaluation_cli import _l2_coverage_diagnostics, _merge_l2_coverage
from riscv2x86_py.l3_trace_support import digest


class BatchEvidenceTests(unittest.TestCase):
    def test_static_counts_and_binding(self):
        req = interface.requirements({"findings": [
            {"translationOutcome": "emitted", "fragment": {"id": "fragment"}}]})
        row, = req["requirements"]
        body = dict(schemaVersion=interface.RESULT, scope="compiler-and-c-interface",
                    requirementIdentity=row["requirementIdentity"], fragmentId="fragment",
                    findingId=row["findingId"], attemptId="attempt", candidateManifestId="manifest",
                    checks=[dict(property="compiler_visibility", status="verified")],
                    status="verified", shellRelationIdentity="shell", reasonCodes=[])
        layer = dict(level="L2", status="verified", detail=json.dumps(body),
                     evidenceIdentity=interface.identity(body))
        result = dict(translationEvaluationLink=dict(l2Requirements=req), candidateManifestId="manifest",
                      attempts=[dict(findingId=row["findingId"], attemptArtifactId="attempt",
                                     validation=dict(layers=[layer]))])
        with TemporaryDirectory() as root:
            counts = _l2_coverage_diagnostics(result, Path(root))
            self.assertEqual(counts["providerArtifactAuditCounts"], {})
            self.assertEqual(counts["fragmentCounts"]["with_interface_result"], 1)
            merged = _merge_l2_coverage([dict(l2CoverageDiagnostics=counts)])
            self.assertEqual(merged["interfaceCheckCounts"]["verified"], 1)
            result["candidateManifestId"] = "different"
            invalid = _l2_coverage_diagnostics(result, Path(root))
            self.assertEqual(invalid["interfaceCheckCounts"]["invalid"], 1)
            self.assertNotIn("verified", invalid["interfaceCheckCounts"])

    def test_trace_binding_and_successor(self):
        with TemporaryDirectory() as tmp:
            work = Path(tmp)
            pc = work / "pc.log"
            pc.write_text("Trace 0x1234 [0: 0000000000400990]\nTrace 0x1234 [0: 0000000000400993]\n")
            binary = work / "plain"
            argv = ["qemu-x86_64", "-singlestep", "-d", "exec,nochain", "-D", str(pc),
                    "-cpu", audit.fence.X86_TRACE_CPU, str(binary)]
            (work / "trace.json").write_text(json.dumps(dict(command=argv, returncode=0)))
            outputs = {}
            for channel in ("stdout", "stderr"):
                path = work / ("trace." + channel)
                path.write_bytes(b"")
                outputs[channel] = digest(path)
            region = dict(start=0x400990, end=0x400993)
            trace = dict(region=region, mechanism={}, cpu=audit.fence.X86_TRACE_CPU,
                         traceDigest=digest(pc), executions=1, bypasses=0)
            args = (work, "target", trace, (binary, region, {}), outputs, "/")
            self.assertEqual(audit.check_trace(*args), 1)
            trace["bypasses"] = 1
            with self.assertRaisesRegex(ValueError, "bypass-count"):
                audit.check_trace(*args)
            trace["bypasses"] = 0
            pc.write_text(pc.read_text().splitlines()[0])
            with self.assertRaisesRegex(ValueError, "trace-digest"):
                audit.check_trace(*args)
            trace["traceDigest"] = digest(pc)
            with self.assertRaisesRegex(ValueError, "incomplete"):
                audit.check_trace(*args)
            pc.unlink()
            with self.assertRaises(FileNotFoundError):
                audit.check_trace(*args)
