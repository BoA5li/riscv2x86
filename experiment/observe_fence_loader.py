"""Record guest loader bindings for one diagnostic RV64 executable."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess

from riscv2x86_py.project_build_contract import digest
from riscv2x86_py.requirement_staging import atomic_json

BINDING = re.compile(
    r"binding file (.+?) \[\d+\] to (.+?) \[\d+\]: .*?symbol `([^']+)'"
)


def observe(executable, sysroot, qemu, output, timeout):
    executable = executable.resolve(strict=True)
    sysroot = sysroot.resolve(strict=True)
    qemu = Path(shutil.which(qemu) or qemu).resolve(strict=True)
    environment = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    elf = subprocess.run(["readelf", "-Whl", str(executable)], env=environment,
                         capture_output=True, text=True, timeout=timeout, check=True).stdout
    if not re.search(r"^\s*Machine:\s*RISC-V\s*$", elf, re.M) or not re.search(
            r"^\s*Class:\s*ELF64\s*$", elf, re.M):
        raise ValueError("expected an RV64 ELF executable")
    entry = re.search(r"^\s*Entry point address:\s*(0x[0-9a-fA-F]+)\s*$", elf, re.M)
    interpreters = re.findall(r"\[Requesting program interpreter: ([^\]]+)\]", elf)
    if entry is None or len(interpreters) != 1 or not Path(interpreters[0]).is_absolute():
        raise ValueError("expected a recorded entry and a single absolute ELF interpreter")

    def guest_path(name):
        path = (sysroot / name.lstrip("/")).resolve(strict=True)
        if not path.is_relative_to(sysroot) or not path.is_file():
            raise ValueError(f"guest path outside declared sysroot: {name}")
        return path

    loader = guest_path(interpreters[0])
    before = {str(p): digest(p) for p in (executable, qemu, loader)}
    argv = [str(qemu), "-L", str(sysroot), "-E", "LD_DEBUG=bindings",
            "-E", "LD_BIND_NOW=1", str(executable)]
    output.mkdir(parents=True, exist_ok=False)
    stdout = output / "stdout.log"
    stderr = output / "loader.log"
    with stdout.open("wb") as out, stderr.open("wb") as err:
        process = subprocess.run(argv, env=environment, cwd=output,
                                 stdout=out, stderr=err, timeout=timeout, check=False)
    bindings = []
    for match in BINDING.finditer(stderr.read_text(errors="replace")):
        requester, provider, symbol = match.groups()
        if requester != str(executable):
            continue
        row = {"symbol": symbol, "reportedProvider": provider}
        if provider == str(executable):
            row.update(providerPath=provider, providerDigest=before[provider])
        elif Path(provider).is_absolute():
            try:
                path = guest_path(provider)
                row.update(providerPath=str(path), providerDigest=digest(path))
            except (OSError, ValueError):
                row["providerPathUnresolved"] = True
        else:
            row["providerPathUnresolved"] = True
        if row not in bindings:
            bindings.append(row)

    if any(digest(path) != expected for path, expected in before.items()):
        raise ValueError("executable, loader or emulator changed during observation")
    report = output / "loader-observation.json"
    atomic_json(report, {
        "schemaVersion": "riscv2x86.fence-loader-observation.v1",
        "status": "observed" if process.returncode == 0 and bindings else "inconclusive",
        "executable": str(executable),
        "elfEntry": int(entry.group(1), 16),
        "guestInterpreter": interpreters[0],
        "artifactDigests": before,
        "argv": argv,
        "environment": environment,
        "returnCode": process.returncode,
        "logs": {str(path): digest(path) for path in (stdout, stderr)},
        "observedExecutableBindings": bindings,
        "semanticApproval": False,
    })
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--sysroot", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-riscv64")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    print("FENCE_LOADER_OBSERVATION=" + str(observe(
        args.executable, args.sysroot, args.qemu, args.output.resolve(), args.timeout)))


if __name__ == "__main__":
    main()
