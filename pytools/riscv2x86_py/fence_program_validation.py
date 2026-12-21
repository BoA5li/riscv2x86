"""Evaluate a single closed-program fence using the real main and emitted edit.

PC traces establish execution of the decoded instruction, not physical ordering.
This bounded experiment does not issue a production backend certificate.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from types import SimpleNamespace

from .fence_context import bind_context, inspect_program, MFENCE
from .l3_fence_machine import mechanism, region_mechanism
from .l3_trace_support import Elf, digest, save


def label(text):
    lines = text.splitlines(keepends=True)
    begin, end = ([i for i, line in enumerate(lines) if line.strip() == tag]
                  for tag in ("#APP", "#NO_APP"))
    if len(begin) != 1 or len(end) != 1 or begin[0] >= end[0]:
        raise ValueError("fence.region.single-app-required")
    for index, tag in ((end[0], "end"), (begin[0] + 1, "begin")):
        lines.insert(index, "__rv2x86_fragment_" + tag + ":\n")
    return "".join(lines)


def execute(directory, name, command):
    command = [str(c) for c in command]
    result = subprocess.run(command, capture_output=True, timeout=120, stdin=subprocess.DEVNULL,
                            env={"PATH": os.environ["PATH"], "LC_ALL": "C"})
    for channel in ("stdout", "stderr"):
        (directory / (name + "." + channel)).write_bytes(getattr(result, channel))
    save(directory / (name + ".json"), {"command": command, "returncode": result.returncode})
    if result.returncode:
        raise ValueError(name + ".nonzero-exit:" + str(result.returncode))
    return result.stdout, result.stderr


def build(source, side, cc, directory, function):
    work = directory / side
    work.mkdir(exist_ok=True)
    flags = ["-std=gnu11", "-O2", "-fno-inline", "-fno-ipa-cp", "-fno-ipa-sra",
             "-fno-pie", "-fno-builtin"]
    if side == "source":
        flags.extend(["-march=rv64gc", "-mabi=lp64d"])
    asm, marked = work / "plain.s", work / "marked.s"
    execute(work, "compile", [cc, *flags, "-S", source, "-o", asm])
    marked.write_text(label(asm.read_text()))
    binaries = []
    for name, path in (("plain", asm), ("marked", marked)):
        binary = work / name
        execute(work, "link-" + name, [cc, *flags, "-no-pie", "-Wl,--build-id=none", path, "-o", binary])
        binaries.append(Elf(binary))
    plain, annotated = binaries
    if (plain.type != 2 or plain.machine != (243 if side == "source" else 62)
            or plain.execution_image() != annotated.execution_image()):
        raise ValueError("fence.region.inconsistent-linked-image")
    region = annotated.region(function)
    return plain.path, region, region_mechanism(plain, region)


def verify_machine(src, dst, scope):
    from .fence_context import CLOSED_ORDERS
    order = "_".join("".join(src[k]).lower() for k in ("predecessors", "successors"))
    if (order not in CLOSED_ORDERS or order != scope["sourceOrdering"]
            or src["machine"] != 243 or dst["machine"] != 62 or dst["kind"] != "ordinary-rw-fence"
            or mechanism(bytes.fromhex(src["bytes"]), 243) != src
            or mechanism(bytes.fromhex(dst["bytes"]), 62) != dst
            or src["orderedPairs"] != scope["requiredPairs"]
            or [p for p in dst["orderedPairs"] if p not in src["orderedPairs"]] != scope["additionalPairs"]
            or any(p not in dst["orderedPairs"] for p in src["orderedPairs"])):
        raise ValueError("fence.machine.order-mismatch")


# Never interpret the host TB pointer as the guest address. Older QEMU
# versions print [guest_pc] or [index: guest_pc] instead of a tuple.
_TRACE = re.compile(
    r"^\s*Trace\s+(?:\d+:\s*)?(?:0x)?[0-9a-f]+\s+\[\s*"
    r"(?:(?:0x)?[0-9a-f]+/((?:0x)?[0-9a-f]+)/(?:0x)?[0-9a-f]+"
    r"(?:/(?:0x)?[0-9a-f]+)*|(?:[0-9]+:\s*)?((?:0x)?[0-9a-f]+))\s*\]", re.I)


def hits(lines, region, *, report=None):
    start, end = region["start"], region["end"]
    if start >= end:
        raise ValueError("fence.trace.invalid-region")
    info = report if report is not None else {}
    info.update(start=hex(start), end=hex(end), traceRows=0, parsed=0,
                starts=0, successors=0, examples=[], regionPCs=[])
    pending = invalid = False
    for line in lines:
        if not re.match(r"^\s*Trace\s", line, re.I):
            continue
        info["traceRows"] += 1
        match = _TRACE.match(line)
        if not match:
            if len(info["examples"]) < 3:
                info["examples"].append(line.strip()[:200])
            continue
        pc = int(match[1] or match[2], 16)
        info["parsed"] += 1
        if not start <= pc <= end:
            # In an unfiltered stream the next PC must be the fall-through.
            if pending and info.get("unfiltered"):
                invalid = True
            continue
        if len(info["regionPCs"]) < 12:
            info["regionPCs"].append(hex(pc))
        info["starts"] += int(pc == start)
        info["successors"] += int(pc == end)
        if pc != (end if pending else start):
            invalid = True
        pending = pc == start
    if info["parsed"] != info["traceRows"]:
        info["failure"] = "unrecognized-trace-row"
    elif not info["traceRows"]:
        info["failure"] = "no-trace-rows"
    elif invalid:
        info["failure"] = "unexpected-pc-sequence"
    elif pending:
        info["failure"] = "missing-successor"
    elif not info["starts"]:
        info["failure"] = "no-region-hit"
    else:
        return info["starts"]
    raise ValueError("fence.trace.incomplete-or-unexecuted-region")


# The uncalibrated x86 user-mode TCG profile explicitly excludes VMX.
# Never override a calibrated backend's pinned CPU or strip guest stderr.
X86_TRACE_CPU = "max,vmx=off"


def trace_command(side, binary, sysroot):
    if side == "source":
        return ["qemu-riscv64", "-L", sysroot, binary]
    if side == "target":
        return ["qemu-x86_64", "-cpu", X86_TRACE_CPU, binary]
    raise ValueError("fence.trace.unknown-side")


class TraceOutputMismatch(ValueError):
    def __init__(self, side, channels):
        self.side = side
        self.channels = channels
        super().__init__("fence.trace.output-changed")


def compare_trace_output(work, side, expected, actual):
    """Compare raw streams, preserving every byte, including emulator diagnostics."""
    changed = {}
    for index, channel in enumerate(("stdout", "stderr")):
        before, after = expected[index], actual[index]
        if before == after:
            continue
        offset = next((i for i, (left, right) in enumerate(zip(before, after))
                       if left != right), min(len(before), len(after)))
        changed[channel] = {
            "firstDifferentByte": offset,
            "expectedBytes": len(before), "observedBytes": len(after),
            "expectedDigest": "sha256:" + sha256(before).hexdigest(),
            "observedDigest": "sha256:" + sha256(after).hexdigest(),
        }
    save(work / "trace-comparison.json", {"side": side, "changed": changed,
                                         "matched": not changed})
    if changed:
        raise TraceOutputMismatch(side, changed)


def trace(work, command, region, expected, *, side):
    tool = command[0]
    help_text = subprocess.run([tool, "-help"], capture_output=True, timeout=10).stdout
    step = "-one-insn-per-tb" if b"-one-insn-per-tb" in help_text else "-singlestep"
    tracefile = work / "pc.log"
    span = hex(region["start"]) + ".." + hex(region["end"])
    # Avoid dependence on x86 TCG address filtering. Stream the log and
    # retain only bounded diagnostics, never register dumps.
    options = [] if side == "target" else ["-dfilter", span]
    tracefile.unlink(missing_ok=True)
    output = execute(work, "trace", [tool, step, "-d", "exec,nochain", "-D", tracefile,
                                     *options, *command[1:]])
    compare_trace_output(work, side, expected, output)
    report = {"side": side, "unfiltered": not options, "step": step}
    try:
        with tracefile.open(errors="replace") as lines:
            count = hits(lines, region, report=report)
        checksum = sha256()
        with tracefile.open("rb") as stream:
            for block in iter(lambda: stream.read(1048576), b""):
                checksum.update(block)
        return {"executions": count, "traceDigest": "sha256:" + checksum.hexdigest()}
    finally:
        save(work / "trace-pc.json", report)


def calibrated_trace(work, backend, side, binary, region, expected):
    from uuid import uuid4
    from .l3_fence_backend import command, parse_capture, validate
    token = uuid4().hex + uuid4().hex
    path = work / "guest-trace.log"
    region = dict(region, exits=[region["end"]])
    # Use the original main with the same argv as L1, without a harness token.
    options = command(backend, side, binary, region, path, token)
    if options[-1] != token:
        raise ValueError("fence.trace.unsupported-command")
    compare_trace_output(work, side, expected, execute(work, "trace", options[:-1]))
    raw = path.read_text()
    count = sum(line.startswith("B ") for line in raw.splitlines())
    parsed = parse_capture(raw, token, "riscv64" if side == "source" else "x86_64", region, count)
    if not count or parsed["memory"] or any(
            row["pcs"] != [region["start"]] or row["exit"] != region["end"]
            for row in parsed["paths"]):
        raise ValueError("fence.trace.region-mismatch")
    validate(backend)
    return {"executions": count, "traceDigest": digest(path), "token": token,
            "backendIdentity": backend["backendIdentity"]}


def checked_scope(source, target, report_path, clang, sysroot):
    report = json.loads(report_path.read_text())
    finding, = report["findings"]
    approval = finding["approvalArtifact"]
    f = SimpleNamespace(**finding)
    f.fragment = SimpleNamespace(**f.fragment)
    ctx = bind_context(source, f, clang, sysroot, bytes.fromhex(f.machineCodeHex))
    if (not ctx or approval.get("orderingProofScope") != ctx.scope()
            or approval.get("rendererSemanticContractId") != MFENCE
            or approval.get("proofStatus") != "approved"
            or ctx.scope()["scopeIdentity"] not in approval["constraintsId"]):
        raise ValueError("fence.program.scope-not-approved")
    # Target offsets can move with whitespace in emitted text.
    f.rewriteBeginOffset += len(target.read_bytes()[f.rewriteBeginOffset:]) - len(
        target.read_bytes()[f.rewriteBeginOffset:].lstrip())
    if inspect_program(target, f, clang, sysroot, target=True) != ctx.calls:
        raise ValueError("fence.program.observer-context-changed")
    return ctx.scope()


def checked_regions(dest, binaries, scope):
    builds = {}
    for side, binary in binaries.items():
        plain = Elf(binary)
        marked = Elf(dest / side / "marked")
        if (plain.type != 2 or plain.machine != (243 if side == "source" else 62)
                or plain.execution_image() != marked.execution_image()):
            raise ValueError("fence.region.inconsistent-linked-image")
        region = marked.region(scope["function"])
        builds[side] = binary, region, region_mechanism(plain, region)
    verify_machine(builds["source"][2], builds["target"][2], scope)
    return builds


def execution_evidence(dest, binaries, scope, original, sysroot, backend_path):
    builds = checked_regions(dest, binaries, scope)
    backend = None
    if backend_path:
        from .l3_fence_backend import validate
        backend = validate(backend_path)
    traces = {}
    for side in ("source", "target"):
        if backend is None:
            cmd = trace_command(side, builds[side][0], sysroot)
            traces[side] = trace(dest / side, cmd, builds[side][1], original, side=side)
            if side == "target":
                traces[side]["cpu"] = X86_TRACE_CPU
        else:
            traces[side] = calibrated_trace(dest / side, backend, side, builds[side][0],
                                            builds[side][1], original)
        traces[side].update(region=builds[side][1], mechanism=builds[side][2])
    if traces["source"]["executions"] != traces["target"]["executions"]:
        raise ValueError("fence.trace.execution-count-mismatch")
    return {"method": "bounded-qemu-pc-trace" if backend is None else "calibrated-fence-region",
            "traces": traces, "scope": scope, "productionAcceptanceClaimed": False,
            "physicalMemoryOrderMeasured": False}


def evaluate(source, dest, clang, sysroot, backend_path=None):
    """Legacy replay adapter. The standard evaluator owns all dispatch."""
    from .closed_program import evaluate_staged
    result = evaluate_staged(source, dest, clang, sysroot, backend_path)
    rows = result["attempts"]
    layers = {}
    for item in (rows[0].get("validation") or {}).get("layers", []) if rows else ():
        detail = item["detail"]
        try:
            value = json.loads(detail)
        except ValueError:
            value = {"detail": detail}
        layers[item["level"]] = dict(value, status=item["status"])
    stopped = next((k for k, v in layers.items() if v["status"] != "verified"), None)
    record = {"status": result["status"], "layers": layers, "scope": "isolated-main-private-wb",
              "productionAcceptanceClaimed": False, "physicalMemoryOrderMeasured": False}
    if stopped:
        record.update(stoppedAt=stopped, reason=layers[stopped].get("reason", "validation incomplete"))
    save(dest / "fence-evaluation.json", record)
    return record
