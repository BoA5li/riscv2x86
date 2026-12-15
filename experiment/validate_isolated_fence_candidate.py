"""Build and validate a diagnostic fence edit in a fresh directory."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

from audit_fence_access_scope import collect
from prepare_fence_context_candidate import digest, prepare
from riscv2x86_py.requirement_staging import atomic_json


def isolated_edit(source, translation, preparation):
    findings = [row for row in translation["findings"]
                if row.get("sourceModelDiagnostics", {}).get("sourceFenceOrdering")
                == preparation["sourceOrdering"]]
    if len(findings) != 1:
        raise ValueError("expected one matching source fence finding")
    finding = findings[0]
    fragment = finding["fragment"]
    if (fragment.get("isVolatile") is not True or fragment.get("clobbers") != ["memory"]
            or any(fragment.get(key) for key in ("inputs", "outputs", "gotoLabels", "hasAsmGoto"))):
        raise ValueError("candidate requires a volatile operand-free asm with only a memory clobber")
    start = finding.get("rewriteBeginOffset", -1)
    end = finding.get("rewriteEndOffset", -1)
    if end <= start:
        start, end = fragment["beginOffset"], fragment["endOffset"]
    expected = finding["rawSourceText"].encode("utf-8")
    if not 0 <= start < end <= len(source) or source[start:end] != expected:
        raise ValueError("source text and reported edit range differ")
    replacement = preparation["candidate"]["statement"].encode("utf-8")
    if not expected.rstrip().endswith(b";"):
        if not source[end:].lstrip().startswith(b";"):
            raise ValueError("expected source statement terminator")
        replacement = replacement.removesuffix(b";")
    target = source[:start] + replacement + source[end:]
    return target, {"beginOffset": start, "endOffset": end,
                    "sourceSliceDigest": digest(expected), "replacementDigest": digest(replacement)}


def run(argv, cwd, label, timeout):
    result = subprocess.run(argv, cwd=cwd, env={"LC_ALL": "C", "PATH": os.defpath},
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    (cwd / f"{label}.stdout").write_bytes(result.stdout)
    (cwd / f"{label}.stderr").write_bytes(result.stderr)
    return {"argv": argv, "returnCode": result.returncode,
            "stdoutDigest": digest(result.stdout), "stderrDigest": digest(result.stderr)}


def tool_path(name):
    path = shutil.which(name)
    if path is None:
        raise ValueError(f"executable tool not found: {name}")
    return str(Path(path).absolute())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "elf", "observer-audit", "translation-report", "preparation", "sysroot", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--caller", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--qemu", default="qemu-riscv64")
    parser.add_argument("--timeout", type=int, default=60)
    args = parser.parse_args()

    elf = args.elf.read_bytes()
    observer = args.observer_audit.read_bytes()
    translation = args.translation_report.read_bytes()
    translated = json.loads(translation)
    inventory = collect(elf, json.loads(observer), translated, args.caller, args.subject, binding_limit=None)
    preparation = prepare(inventory, translation_digest=digest(translation), observer_digest=digest(observer))
    if preparation != json.loads(args.preparation.read_bytes()):
        raise ValueError("preparation does not match replayed input evidence")

    source = args.source.read_bytes()
    target, edit = isolated_edit(source, translated, preparation)
    cc = tool_path(args.cc)
    qemu = tool_path(args.qemu)
    sysroot = str(args.sysroot.resolve(strict=True))
    directory = args.output.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "candidate.c").write_bytes(target)
    source_copy = directory / "source.elf"
    source_copy.write_bytes(elf)
    source_copy.chmod(0o700)
    build = run([cc, "-m64", "-O0", "-std=gnu11", "candidate.c", "-o", "target.elf"],
                directory, "build", args.timeout)
    report = {
        "schemaVersion": "riscv2x86.fence-isolated-validation.v1",
        "candidatePreparationIdentity": preparation["candidatePreparationIdentity"],
        "sourceDigest": digest(source), "sourceExecutableDigest": digest(elf),
        "targetSourceDigest": digest(target), "edit": edit, "build": build,
        "sourceToExecutableBuildBindingVerified": False,
        "semanticApproval": False, "publicationAllowed": False,
    }
    passed = False
    if build["returnCode"] == 0:
        image = (directory / "target.elf").read_bytes()
        if image[:7] != b"\x7fELF\x02\x01\x01" or image[18:20] != b"\x3e\x00":
            raise ValueError("target build did not emit an x86-64 ELF")
        source_run = run([qemu, "-L", sysroot, "./source.elf"], directory, "source", args.timeout)
        target_run = run(["./target.elf"], directory, "target", args.timeout)
        passed = (source_run["returnCode"] == target_run["returnCode"] == 0
                  and source_run["stdoutDigest"] == target_run["stdoutDigest"]
                  and source_run["stderrDigest"] == target_run["stderrDigest"])
        report.update(targetExecutableDigest=digest(image), sourceRun=source_run,
                      targetRun=target_run, finiteExecutionMatch=passed)
    report["compilerInterface"] = {
        "sourceShellChecked": True,
        "targetShellBoundToPreparation": True,
        "compiledInterfaceVerified": False,
    }
    path = directory / "isolated-validation.json"
    atomic_json(path, report)
    print(f"FENCE_ISOLATED_VALIDATION={path}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
