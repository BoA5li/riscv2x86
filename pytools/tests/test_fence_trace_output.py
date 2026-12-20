"""L3 stream comparison and x86 user-mode CPU selection."""
import json
from pathlib import Path
import platform
import shutil
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from riscv2x86_py import fence_program_validation as fence


WARNING = b"warning: TCG doesn't support requested feature: CPUID.01H:ECX.vmx [bit 5]\n"


class FenceTraceOutputTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)

    def test_cpu_scope(self):
        self.assertEqual(fence.trace_command("source", "guest", "/rootfs"),
                         ["qemu-riscv64", "-L", "/rootfs", "guest"])
        self.assertEqual(fence.trace_command("target", "guest", "/rootfs"),
                         ["qemu-x86_64", "-cpu", "max,vmx=off", "guest"])
        with self.assertRaises(ValueError):
            fence.trace_command("unknown", "guest", "")

    def test_diagnostics_never_filtered(self):
        expected = (b"ok\n", b"")
        with self.assertRaises(fence.TraceOutputMismatch) as failure:
            fence.compare_trace_output(self.work, "target", expected, (expected[0], WARNING))
        self.assertEqual(failure.exception.side, "target")
        data = json.loads((self.work / "trace-comparison.json").read_text())
        self.assertFalse(data["matched"])
        self.assertEqual(list(data["changed"]), ["stderr"])
        self.assertEqual(data["changed"]["stderr"]["firstDifferentByte"], 0)

    def test_changed_guest_streams(self):
        with self.assertRaises(fence.TraceOutputMismatch) as failure:
            fence.compare_trace_output(self.work, "source", (b"123", b"err\xff"),
                                       (b"12", b"err\x00"))
        changes = failure.exception.channels
        self.assertEqual(changes["stdout"]["firstDifferentByte"], 2)
        self.assertEqual(changes["stderr"]["firstDifferentByte"], 3)

    def test_matched_streams_still_require_completed_execution(self):
        output = (b"ok", b"guest message")
        with patch.object(fence.subprocess, "run", return_value=SimpleNamespace(stdout=b"-singlestep")), \
                patch.object(fence, "execute", return_value=output) as execute:
            def capture(*args):
                (self.work / "pc.log").write_text("Trace 0: 0x0 [0/10/0/0]\n")
                return output
            execute.side_effect = capture
            with self.assertRaisesRegex(ValueError, "incomplete-or-unexecuted"):
                fence.trace(self.work, fence.trace_command("target", "prog", ""),
                            {"start": 16, "end": 19}, output, side="target")
            self.assertEqual(execute.call_args.args[2][-3:], ["-cpu", "max,vmx=off", "prog"])

    def test_calibrated_argv_preserved(self):
        backend = SimpleNamespace(command=lambda *args: ["pinned", "-cpu", "fixed", "guest", args[-1]],
                                  parse_capture=None, validate=None)
        with patch.dict(sys.modules, {"riscv2x86_py.l3_fence_backend": backend}), \
                patch.object(fence, "execute", return_value=(b"ok", b"unexpected")) as execute:
            with self.assertRaises(fence.TraceOutputMismatch):
                fence.calibrated_trace(self.work, {}, "target", "guest",
                                       {"start": 16, "end": 19}, (b"ok", b""))
            self.assertEqual(execute.call_args.args[2], ["pinned", "-cpu", "fixed", "guest"])

    def test_nonzero_exit_keeps_raw_stderr(self):
        with self.assertRaisesRegex(ValueError, "nonzero-exit:7"):
            fence.execute(self.work, "trace", [sys.executable, "-c",
                          "import sys; sys.stderr.write('guest error'); sys.exit(7)"])
        self.assertEqual((self.work / "trace.stderr").read_bytes(), b"guest error")

    @unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("gcc") and
                         shutil.which("qemu-x86_64"), "requires x86 GCC and qemu-x86_64")
    def test_real_x86_trace(self):
        source = self.work / "program.c"
        source.write_text('#include <stdio.h>\n'
                          'void unit(void){__asm__ volatile ("mfence" ::: "memory");}'
                          'int main(void){unit(); puts("ok"); fputs("guest", stderr); return 0;}')
        binary, region, _ = fence.build(source, "target", "gcc", self.work, "unit")
        expected = fence.execute(self.work, "native", [binary])
        self.assertEqual(expected, (b"ok\n", b"guest"))
        result = fence.trace(self.work / "target", fence.trace_command("target", binary, ""),
                             region, expected, side="target")
        self.assertEqual(result["executions"], 1)

    def test_guest_pc_formats(self):
        for fmt in ("Trace 0xabc [0x{}]", "Trace 0: 0xabc [0/{}/0/0]",
                    " Trace 0: 0xabc [0x0/0x{}/0x1] unit"):
            rows = [fmt.format(pc) for pc in ("ff", "10", "13", "10", "13", "aa")]
            self.assertEqual(fence.hits(rows, dict(start=16, end=19), report={"unfiltered": True}), 2)

    def test_missing_and_ambiguous_evidence(self):
        for pcs, failure in (([], "no-trace-rows"), (["ff"], "no-region-hit"),
                             (["10"], "missing-successor"),
                             (["10", "zz", "13"], "unrecognized-trace-row"),
                             (["10", "ff", "13"], "unexpected-pc-sequence"),
                             (["10", "11", "13"], "unexpected-pc-sequence")):
            report = {"unfiltered": True}
            rows = [f"Trace 0: 0x10 [0/{pc}/0/0]" for pc in pcs]
            with self.assertRaises(ValueError):
                fence.hits(rows, dict(start=16, end=19), report=report)
            self.assertEqual(report["failure"], failure)

    def test_qemu_211_guest_address(self):
        # Real startup row, then synthetic fence and fall-through records.
        rows = ["Trace 0x557e9df0f100 [0: 0000004000802090] ",
                "Trace 0x557e9df0f200 [0: 0000000000400990] probe_0",
                "Trace 0x557e9df0f340 [0: 0000000000400993]"]
        report = {"unfiltered": True}
        self.assertEqual(fence.hits(rows, dict(start=0x400990, end=0x400993),
                                    report=report), 1)
        self.assertEqual(report["parsed"], 3)
        self.assertEqual(report["regionPCs"], ["0x400990", "0x400993"])

    def test_legacy_host_pointer_and_malformed_pc(self):
        for field, reason in (("0: 0000004000802090", "no-region-hit"),
                              ("0:", "unrecognized-trace-row"),
                              ("0: 10zz", "unrecognized-trace-row"),
                              ("0: 10/13/00", "unrecognized-trace-row")):
            report = {"unfiltered": True}
            rows = [f"Trace 0x10 [{field}]", "Trace 0x13 [0: 0000000000000040]"]
            with self.assertRaises(ValueError):
                fence.hits(rows, dict(start=16, end=19), report=report)
            self.assertEqual(report["failure"], reason)
