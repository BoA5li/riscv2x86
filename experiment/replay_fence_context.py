"""Replay and join source, build, and loader evidence for a fence audit."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

from audit_fence_context import audit
from observe_fence_loader import observe
from riscv2x86_py.compiler_local_object_uses import associate_external_bindings
from riscv2x86_py.project_build_contract import digest
from riscv2x86_py.requirement_staging import atomic_json


def source_build_commands(compiler, source, obj, executable, *, link_map=None):
    flags = ["-march=rv64gc", "-mabi=lp64d", "-std=gnu11", "-O0"]
    map_flags = [f"-Wl,-Map,{link_map}"] if link_map is not None else []
    return [
        [str(compiler), *flags, "-c", str(source), "-o", str(obj)],
        [str(compiler), *flags, str(obj), *map_flags, "-o", str(executable)],
    ]


def replay(args):
    run = args.run.resolve(strict=True)
    output = args.output.resolve()
    prior = json.loads(args.loader_observation.read_text())
    if (prior.get("schemaVersion") != "riscv2x86.fence-loader-observation.v1"
            or prior.get("status") != "observed" or prior.get("returnCode") != 0
            or prior.get("semanticApproval") is not False):
        raise ValueError("expected a successful diagnostic loader observation")

    context = audit(run, [args.case], args.entry)
    record = context["cases"][0]
    source = Path(record["source"]).resolve(strict=True)
    source_digest = record["compilerEvidence"]["inventory"]["sourceDigest"]
    if digest(source) != source_digest:
        raise ValueError("source differs from the compiler audit")
    executable = args.executable.resolve(strict=True)
    sysroot = args.sysroot.resolve(strict=True)
    qemu = Path(shutil.which(args.qemu) or args.qemu).resolve(strict=True)
    recorded_argv = [str(qemu), "-L", str(sysroot), "-E", "LD_DEBUG=bindings",
                     "-E", "LD_BIND_NOW=1", str(executable)]
    if prior.get("executable") != str(executable) or prior.get("argv") != recorded_argv:
        raise ValueError("executable or loader invocation differs from the recorded scope")
    for artifact in (executable, qemu):
        if digest(artifact) != prior["artifactDigests"].get(str(artifact)):
            raise ValueError(f"recorded artifact changed: {artifact}")

    compiler = Path(shutil.which(args.cc) or args.cc).resolve(strict=True)
    compiler_digest = digest(compiler)
    if compiler_digest != args.compiler_digest:
        raise ValueError("compiler differs from the declared formal build")
    output.mkdir(parents=True, exist_ok=False)
    obj = output / "replay.o"
    rebuilt = output / "replay.elf"
    commands = source_build_commands(compiler, source, obj, rebuilt)
    for name, command in zip(("compile", "link"), commands):
        with (output / f"{name}.log").open("wb") as log:
            subprocess.run(command, stdout=log, stderr=subprocess.STDOUT,
                           check=True, timeout=args.timeout)
    replay_digest = digest(rebuilt)
    if replay_digest != digest(executable):
        raise ValueError("rebuilt bytes differ from the observed executable")
    observation_path = observe(executable, sysroot, str(qemu), output / "loader", args.timeout)
    current = json.loads(observation_path.read_text())
    for key in ("status", "returnCode", "argv", "environment", "artifactDigests",
                "elfEntry", "guestInterpreter", "observedExecutableBindings"):
        if current[key] != prior[key]:
            raise ValueError(f"loader observation differs: {key}")
    if digest(source) != source_digest or digest(compiler) != compiler_digest:
        raise ValueError("source or compiler changed during replay")

    object_uses = record.get("localObjectUses") or {}
    call_evidence = associate_external_bindings(
        object_uses.get("externalOrUnresolvedCalls", []), current)
    report = output / "fence-context-replay.json"
    atomic_json(report, {
        "schemaVersion": "riscv2x86.fence-context-replay.v1",
        "sourceAudit": context,
        "build": {"commands": commands, "compilerDigest": compiler_digest,
                  "sourceDigest": source_digest, "rebuiltExecutable": str(rebuilt),
                  "executableDigest": replay_digest},
        "loaderObservation": current,
        "externalCallEvidence": call_evidence,
        "loaderReplayMatched": True,
        "executableRebuildByteMatched": True,
        "remainingObligations": [
            "linked-entry-and-external-effect-proof-required",
            "memory-observer-isolation-proof-required",
            "target-equivalence-and-publication-check-required",
        ],
        "semanticApproval": False,
    })
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "executable", "loader-observation", "sysroot", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("case", "entry", "compiler-digest"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--cc", default="riscv64-linux-gnu-gcc")
    parser.add_argument("--qemu", default="qemu-riscv64")
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()
    print(f"FENCE_CONTEXT_REPLAY={replay(args)}")


if __name__ == "__main__":
    main()
