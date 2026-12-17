"""Collect bounded write-object observations on the audited RV64 deployment."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import time

from riscv2x86_py.native_elf_runtime import parse
from riscv2x86_py.requirement_staging import atomic_json


# Offsets and bytes belong to this exact observation profile, not proof rules.
LIBC = "134340774d664eccb46f1c95605368c5ab5f12951bb4bcbb6750c96e69ac7c77"
LOADER = "1bd7b4ce019af9fdf60378cc6718179d3e8cc8b3243398da1d764668636cc0e4"
QEMU = "6aa26c96191181f3a8aec8bf6847e9c9663b488095a637b0cfbee82004fe0a6a"
IMAGES = {
    "4b1a2f459896bb3cb295c7920d97cf80d3d58f1415f9066fc27d7128f4716007",
    "eb0e48ba60b454f0d3aaf0010e3b95cc4801bba2b40bdb78950a1c75620f9cf8",
}
SITES = {
    0x3f23a: ("efd06f8d", "decimal"),
    0x3f282: ("efd0af9e", "alternate"),
    0x5b684: ("3971", "flush"),
    0x5b6d2: ("8297", "write-callback"),
    0x5b722: ("8297", "seek-callback"),
}

# Direct-call sites in the same byte-pinned libc observation profile.
SUCCESSOR_SITES = {
    0x5bef4: ("eff0131c", "write-successor"),
    0x5bf24: ("eff0d321", "write-successor"),
}

GDB_BODY = '''
import collections
import gdb
import json

def reg(name):
    return int(gdb.parse_and_eval("$" + name))

def read(address, size):
    return bytes(gdb.selected_inferior().read_memory(address, size))

def word(address):
    return int.from_bytes(read(address, 8), "little")

def buffer_observation():
    stream, data, length = reg("a0"), reg("a1"), reg("a2")
    row = dict(streamAddress=stream, dataAddress=data, length=length,
               currentSp=reg("sp"), mainEntrySp=main_entry_sp,
               bufferUpdateCount=len(lifecycle["updates"]),
               mainReturnObserved=main_return_observed)
    # Only interpret FILE fields on the digest-pinned stdout object.
    if stream == bias + 0x108470:
        row.update(stdoutWriteBase=word(stream + 32),
                   stdoutWritePointer=word(stream + 40),
                   stdoutBufferBase=word(stream + 56),
                   stdoutBufferEnd=word(stream + 64))
    try:
        row["debuggerMappingText"] = gdb.execute("info proc mappings", to_string=True)
    except gdb.error:
        row["debuggerMappingText"] = None
    return row

def stdout_bounds():
    return [word(stdout + 56), word(stdout + 64)]

class BufferWatch(gdb.Breakpoint):
    def __init__(self, offset):
        super().__init__("*(unsigned long long *)%#x" % (stdout + offset),
                         type=gdb.BP_WATCHPOINT, wp_class=gdb.WP_WRITE, internal=True)
        self.offset = offset

    def stop(self):
        lifecycle["updates"].append(dict(fieldOffset=self.offset, stopPc=reg("pc"),
                                         bounds=stdout_bounds(),
                                         mainReturnObserved=main_return_observed))
        return False

class AllocateReturn(gdb.Breakpoint):
    def __init__(self):
        super().__init__("*%#x" % reg("ra"), internal=True)
        self.entry_sp = reg("sp")
        self.before = stdout_bounds()

    def stop(self):
        if reg("sp") == self.entry_sp:
            lifecycle["allocationReturns"].append(dict(
                before=self.before, after=stdout_bounds(), returnValue=reg("a0"),
                stopPc=reg("pc"), mainReturnObserved=main_return_observed))
            self.enabled = False
        return False

class AllocateEntry(gdb.Breakpoint):
    def stop(self):
        if reg("a0") == stdout:
            AllocateReturn()
        return False

class MainReturn(gdb.Breakpoint):
    def stop(self):
        global main_return_observed
        if reg("sp") != main_entry_sp:
            return False
        main_return_observed = True
        self.enabled = False
        return False

class Monitor(gdb.Breakpoint):
    def __init__(self, site, kind):
        super().__init__("*%#x" % (bias + site), internal=True)
        self.site, self.kind = hex(site), kind

    def stop(self):
        hits[self.site] += 1
        kind = self.kind
        if kind == "decimal":
            # Address geometry only. No buffer contents or guard values.
            row = dict(radix=reg("a2"), endFromSp=reg("a1") - reg("sp"),
                       endFromFrameBase=reg("a1") - reg("s0"),
                       frameSpan=reg("s0") - reg("sp"))
        elif kind == "alternate":
            row = dict(destinationFromSp=reg("a0") - reg("sp"),
                       destinationFromFrameBase=reg("a0") - reg("s0"))
        elif kind == "flush":
            row = dict(streamFromLibc=reg("a0") - bias,
                       dataFromLibc=reg("a1") - bias, **buffer_observation())
        elif kind == "write-successor":
            row = dict(callSp=reg("sp"), fd=reg("a0"), dataAddress=reg("a1"),
                       length=reg("a2"), streamAddress=reg("s2"),
                       mainReturnObserved=main_return_observed)
        else:
            row = dict(targetFromLibc=(reg("a5") & ~1) - bias)
            if kind == "write-callback":
                row.update(buffer_observation())
        rows[self.site][tuple(sorted(row.items()))] += 1
        return False

gdb.Breakpoint("*0x10550", temporary=True, internal=True)
gdb.execute("continue")
if reg("pc") != 0x10550:
    raise gdb.GdbError("expected stop at audited main")
main_entry_sp = reg("sp")
main_return_observed = False
MainReturn("*%#x" % reg("ra"), internal=True)
printf = word(0x12020)
bias = printf - 0x44b24
if bias <= 0 or bias % 4096 or read(printf, 4) != bytes.fromhex("1d712ef4"):
    raise gdb.GdbError("unexpected resolved printf entry")
stdout = bias + 0x108470
lifecycle = dict(initialBounds=stdout_bounds(), updates=[], allocationReturns=[],
                 allocationEntryOffset=allocation_entry,
                 scope="from-audited-main-entry-until-process-exit")
if allocation_entry is not None:
    AllocateEntry("*%#x" % (bias + allocation_entry), internal=True)
if trace_buffer:
    BufferWatch(56)
    BufferWatch(64)
lifecycle["watchpointsRequested"] = trace_buffer
hits = {hex(site): 0 for site in sites}
rows = collections.defaultdict(collections.Counter)
for site, (encoding, kind) in sites.items():
    if read(bias + site, len(bytes.fromhex(encoding))) != bytes.fromhex(encoding):
        raise gdb.GdbError("audited instruction mismatch at %#x" % site)
    Monitor(site, kind)
gdb.execute("continue")
print("FENCE_WRITE_OBJECTS=" + json.dumps({
    "libcBias": bias,
    "stdoutBufferLifecycle": lifecycle,
    "sites": {hex(site): {"kind": kind, "hits": hits[hex(site)],
                         "samples": [dict(dict(row), count=count)
                                     for row, count in rows[hex(site)].items()]}
              for site, (_, kind) in sites.items()}
}, sort_keys=True))
'''


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def collect(elf, sysroot, qemu, gdb, port, output, timeout, trace_buffer=False, trace_successors=False):
    images = {"elf": elf, "qemu": qemu, "libc": sysroot / "lib/libc.so.6",
              "loader": sysroot / "lib/ld-linux-riscv64-lp64d.so.1"}
    identities = {name: digest(path) for name, path in images.items()}
    if (identities["elf"] not in IMAGES or identities["qemu"] != QEMU
            or identities["libc"] != LIBC or identities["loader"] != LOADER):
        raise ValueError("artifacts do not match the audited observation profile")

    allocation_entries = {
        row["value"] for row in parse(images["libc"].read_bytes())["dynamicSymbols"]
        if row["name"] == "_IO_file_doallocate" and row["defined"]
        and row["type"] == 2 and row["size"] > 0
    }
    allocation_entry = next(iter(allocation_entries)) if len(allocation_entries) == 1 else None
    output.mkdir(parents=True, exist_ok=False)
    sites = dict(SITES)
    if trace_successors:
        sites.update(SUCCESSOR_SITES)
    commands = output / "observe.gdb"
    commands.write_text(
        f"set pagination off\nset confirm off\nset sysroot {sysroot}\n"
        f"target remote 127.0.0.1:{port}\npython\nsites = {sites!r}\n"
        f"trace_buffer = {trace_buffer!r}\nallocation_entry = {allocation_entry!r}\n" + GDB_BODY + "\nend\n", encoding="utf-8")
    qemu_argv = [str(qemu), "-L", str(sysroot), "-E", "LD_BIND_NOW=1",
                 "-g", str(port), str(elf)]
    gdb_argv = [gdb, "-q", "-nx", "-batch", "-x", str(commands), str(elf)]
    environment = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    log = output / "gdb.log"
    with (output / "stdout.log").open("wb") as stdout, (output / "qemu.log").open("wb") as stderr:
        process = subprocess.Popen(qemu_argv, stdin=subprocess.DEVNULL, stdout=stdout,
                                   stderr=stderr, env=environment)
        try:
            time.sleep(0.5)
            if process.poll() is not None:
                raise ValueError("QEMU exited before debugger attachment")
            with log.open("wb") as stream:
                subprocess.run(gdb_argv, stdout=stream, stderr=subprocess.STDOUT,
                               env=environment, timeout=timeout, check=True)
            if process.wait(timeout=timeout) != 0:
                raise ValueError("QEMU did not exit successfully")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    if identities != {name: digest(path) for name, path in images.items()}:
        raise ValueError("observed artifacts changed during execution")
    prefix = "FENCE_WRITE_OBJECTS="
    lines = [line[len(prefix):] for line in log.read_text(errors="replace").splitlines()
             if line.startswith(prefix)]
    if len(lines) != 1:
        raise ValueError("expected exactly one completed debugger summary")
    report = output / "write-objects.json"
    atomic_json(report, {
        "schemaVersion": "riscv2x86.fence-write-object-observation.v1",
        "artifactDigests": identities, "qemuCommand": qemu_argv, "gdbCommand": gdb_argv,
        "debuggerScriptDigest": digest(commands), "debuggerLogDigest": digest(log),
        "observationScope": "one-recorded-debugger-run",
        "observation": json.loads(lines[0]),
        "unobservedPathsExcluded": False, "effectsProved": False, "semanticApproval": False,
    })
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("elf", "sysroot", "qemu", "output"):
        parser.add_argument(f"--{key}", type=Path, required=True)
    parser.add_argument("--gdb", default="gdb-multiarch")
    parser.add_argument("--port", type=int, default=12357)
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--trace-buffer", action="store_true")
    parser.add_argument("--trace-successors", action="store_true")
    args = parser.parse_args()
    gdb = shutil.which(args.gdb)
    if gdb is None or not 1 <= args.port <= 65535 or args.timeout <= 0:
        parser.error("expected an available debugger, valid port and positive timeout")
    report = collect(args.elf.resolve(), args.sysroot.resolve(), args.qemu.resolve(),
                     gdb, args.port, args.output.resolve(), args.timeout, args.trace_buffer, args.trace_successors)
    print(f"FENCE_WRITE_OBJECTS_REPORT={report}")


if __name__ == "__main__":
    main()
