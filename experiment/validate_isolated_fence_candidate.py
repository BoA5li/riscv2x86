"""Build and validate a diagnostic fence edit in a fresh directory."""
import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess

from audit_fence_access_scope import collect
from prepare_fence_context_candidate import digest, prepare
from replay_fence_context import source_build_commands
from riscv2x86_py.native_compiler_elimination import rtl_facts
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


def inspect_compiler_barrier(raw, source, edit, candidate):
    """Verify the scoped empty GNU asm contract in GCC final RTL."""
    facts = rtl_facts(raw)
    if (candidate["volatile"] is not True or candidate["compilerMemoryClobber"] is not True
            or candidate["hardwareFencePairsEmitted"]):
        raise ValueError("unsupported compiler-barrier candidate contract")
    line = source.count(b"\n", 0, edit["beginOffset"]) + 1
    # Match a complete RTL instruction pattern, never a clobber from an
    # adjacent instruction or a string containing RTL-like text.
    pattern = re.compile(
        r'^\(insn [^\n]* \(parallel \[\s*'
        r'\(asm_operands/v \(""\) \(""\) 0 \[\]\s*\[\]\s*\[\] '
        r'(?:[^\s()"]*/)?candidate\.c:(?P<line>[0-9]+)(?::[0-9]+)?\)\s*'
        r'\(clobber \(mem:BLK \(scratch\) \[[^\]\n]*\]\)\)\s*'
        r'(?:\(clobber \(reg:CCFP [0-9]+ fpsr\)\)\s*)?(?:\(clobber \(reg:CC [0-9]+ flags\)\)\s*)?'
        r'\]\)', re.MULTILINE
    )
    matches = [m for m in pattern.finditer(raw.decode("utf-8")) if int(m["line"]) == line]
    if facts["asmNodeCount"] != 1 or len(matches) != 1:
        raise ValueError("expected one volatile operand-free memory barrier at the edited source line")
    return {"rtlDigest": digest(raw), "sourceLine": line, "asmNodeCount": facts["asmNodeCount"],
            "volatile": True, "memoryClobber": True, "inputCount": 0, "outputCount": 0,
            "gotoLabelCount": 0, "scope": "gcc-final-rtl-of-isolated-target-build"}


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


def verify_source_build(compiler, source_path, source, expected_elf, directory, timeout):
    source_path = source_path.absolute()
    if source_path.read_bytes() != source:
        raise ValueError("source changed before build replay")
    obj = directory / source_path.with_suffix(".o").name
    rebuilt = directory / "source.rebuilt.elf"
    compiler_path = Path(compiler)
    compiler_digest = digest(compiler_path.read_bytes())
    commands = source_build_commands(compiler, source_path, obj, rebuilt,
                                     link_map=directory / "source.rebuilt.map")
    compile_result = run(commands[0], directory, "source-compile", timeout)
    evidence = {"compilerDigest": compiler_digest, "compile": compile_result,
                "sourcePath": str(source_path),
                "status": "compile-failed"}
    if compile_result["returnCode"] != 0:
        return evidence
    link_result = run(commands[1], directory, "source-link", timeout)
    evidence.update(link=link_result, objectDigest=digest(obj.read_bytes()), status="link-failed")
    if link_result["returnCode"] != 0:
        return evidence
    built = rebuilt.read_bytes()
    unchanged = (source_path.read_bytes() == source
                 and digest(compiler_path.read_bytes()) == compiler_digest)
    evidence.update(rebuiltExecutableDigest=digest(built),
                    status=("byte-matched" if unchanged and built == expected_elf
                            else "rebuild-mismatch"))
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "elf", "observer-audit", "translation-report", "preparation", "sysroot", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--caller", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--source-cc", help="Rebuild source and require identity with the audited RV64 ELF")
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
    build = run([cc, "-m64", "-O0", "-std=gnu11", "-fdump-rtl-final=target.final.rtl",
                 "candidate.c", "-o", "target.elf"],
                directory, "build", args.timeout)
    report = {
        "schemaVersion": "riscv2x86.fence-isolated-validation.v1",
        "candidatePreparationIdentity": preparation["candidatePreparationIdentity"],
        "sourceDigest": digest(source), "sourceExecutableDigest": digest(elf),
        "targetSourceDigest": digest(target), "edit": edit, "build": build,
        "sourceToExecutableBuildBindingVerified": False,
        "semanticApproval": False, "publicationAllowed": False,
    }
    if args.source_cc:
        evidence = verify_source_build(
            tool_path(args.source_cc), args.source, source, elf, directory, args.timeout)
        report["sourceBuildReplay"] = evidence
        report["sourceToExecutableBuildBindingVerified"] = evidence["status"] == "byte-matched"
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
    if build["returnCode"] == 0:
        try:
            evidence = inspect_compiler_barrier(
                (directory / "target.final.rtl").read_bytes(), target, edit, preparation["candidate"])
        except (OSError, ValueError) as exc:
            report["compilerInterface"]["reason"] = str(exc)
        else:
            report["compilerInterface"].update(compiledInterfaceVerified=True, evidence=evidence)
    path = directory / "isolated-validation.json"
    atomic_json(path, report)
    print(f"FENCE_ISOLATED_VALIDATION={path}")
    accepted = (passed and report["compilerInterface"]["compiledInterfaceVerified"]
                and (not args.source_cc or report["sourceToExecutableBuildBindingVerified"]))
    return 0 if accepted else 1


if __name__ == "__main__":
    raise SystemExit(main())
