"""Run a bounded L3 ordering experiment on a normal materialized candidate."""
import argparse
import json
from pathlib import Path
import re
import shutil

from riscv2x86_py.approved_replacement import approved_replacement
from riscv2x86_py.candidate_materialization import (
    load_candidate_artifact_manifest, verify_candidate_artifact_manifest,
)
from riscv2x86_py.l2_compiler_interface import _check_edit
from riscv2x86_py.l3_scoped_fence_order import compare_ordering
from riscv2x86_py.l3_trace_support import Elf, digest, identity, run, save
from riscv2x86_py.translation_attempt import load_translation_attempt_archive
from validate_isolated_fence_candidate import inspect_compiler_barrier


_TEMPLATE = re.compile(rb'\b(?:__asm__|__asm|asm)\s+(?:__volatile__|__volatile|volatile)'
                       rb'\s*\(\s*"((?:[^"\\]|\\.)*)"\s*:')
_BEGIN = "rv2x86_order_region_begin"
_END = "rv2x86_order_region_end"


def mark(statement):
    match = _TEMPLATE.search(statement)
    if match is None:
        raise ValueError("L3_SCOPED_FENCE_SINGLE_TEMPLATE_REQUIRED")
    start, end = match.span(1)
    return (statement[:start] + _BEGIN.encode() + b":\\n\\t" + statement[start:end]
            + b"\\n\\t" + _END.encode() + b":" + statement[end:])


def build_region(text, start, end, function, compiler, side, directory):
    directory.mkdir()
    source = directory / "candidate.c"
    original = directory / "original.o"
    marked = directory / "marked.o"
    rtl = directory / "final.rtl"
    flags = ["-O0", "-std=gnu11"]
    flags += ["-march=rv64gc", "-mabi=lp64d"] if side == "source" else ["-m64"]

    source.write_bytes(text)
    dump = [] if side == "source" else ["-fdump-rtl-final=" + str(rtl)]
    run([compiler, *flags, *dump, "-c", source, "-o", original], directory, "original")
    source.write_bytes(text[:start] + mark(text[start:end]) + text[end:])
    try:
        run([compiler, *flags, "-c", source, "-o", marked], directory, "marked")
    finally:
        source.write_bytes(text)

    before, after = Elf(original), Elf(marked)
    machine = 243 if side == "source" else 62
    original_code = before.code(function)
    if before.machine != machine or after.machine != machine or original_code != after.code(function):
        raise ValueError("L3_SCOPED_FENCE_LABELS_CHANGED_FUNCTION_BYTES")
    begin, _, begin_section, _ = after.symbol(_BEGIN)
    stop, _, stop_section, _ = after.symbol(_END)
    entry, size, section, _ = after.symbol(function)
    if not (section == begin_section == stop_section and entry <= begin <= stop <= entry + size):
        raise ValueError("L3_SCOPED_FENCE_REGION_OUTSIDE_FUNCTION")
    evidence = {
        "compilerDigest": digest(compiler), "flags": flags,
        "translationUnitDigest": digest(source), "objectDigest": digest(original),
        "markedObjectDigest": digest(marked),
        "regionOffsets": [begin - entry, stop - entry],
    }
    if side == "target":
        evidence["compilerInterface"] = inspect_compiler_barrier(
            rtl.read_bytes(), text, {"beginOffset": start},
            {"volatile": True, "compilerMemoryClobber": True, "hardwareFencePairsEmitted": []},
        )
    return original_code[begin - entry:stop - entry], evidence


def validate(case, output, deployment, source_cc, target_cc):
    report_path = case / "translated.json"
    archive_path = case / "translated.json.attempts.json"
    source_root, target_root = case / "source", case / "candidate-staging"
    manifest = load_candidate_artifact_manifest(case / "candidate-manifest.json")
    verify_candidate_artifact_manifest(
        manifest, source_root=source_root, staging_root=target_root,
        translated_report=report_path, attempt_archive=archive_path,
    )
    if len(manifest.edits) != 1:
        raise ValueError("L3_SCOPED_FENCE_SINGLE_EDIT_REQUIRED")
    edit, = manifest.edits
    attempts = {row.artifact_id: row for row in load_translation_attempt_archive(archive_path).attempts}
    _check_edit(manifest, attempts, edit, source_root, target_root)
    attempt = attempts[edit.attempt_artifact_id]
    finding = json.loads(report_path.read_text())["findings"][int(edit.finding_id.split(":", 2)[1])]
    fragment = finding["fragment"]
    replacement = approved_replacement(finding).encode()
    if fragment["id"] != attempt.fragment_id or replacement.decode() != attempt.candidate_replacement:
        raise ValueError("L3_SCOPED_FENCE_ATTEMPT_MISMATCH")

    source = (source_root / edit.relative_path).read_bytes()
    target = (target_root / edit.relative_path).read_bytes()
    start, end = edit.begin_offset, edit.end_offset
    if source[:start] + replacement + source[end:] != target:
        raise ValueError("L3_SCOPED_FENCE_ONLY_LOCAL_EDIT_SUPPORTED")
    output.mkdir(parents=True, exist_ok=False)
    function = fragment["enclosingFunction"]
    source_bytes, source_evidence = build_region(
        source, start, end, function, source_cc, "source", output / "source")
    target_bytes, target_evidence = build_region(
        target, start, start + len(replacement), function, target_cc, "target", output / "target")
    result = compare_ordering(source_bytes, target_bytes, finding["approvalArtifact"], deployment)
    evidence = {
        "result": result, "manifestIdentity": manifest.manifest_id,
        "translatedReportDigest": digest(report_path), "edit": edit.to_dict(),
        "source": source_evidence, "target": target_evidence,
        "runtimeExecutionObserved": False,
    }
    return dict(evidence, evidenceIdentity=identity(evidence))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-directory", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--deployment-contract", required=True)
    parser.add_argument("--source-cc", default="riscv64-linux-gnu-gcc")
    parser.add_argument("--target-cc", default="gcc")
    args = parser.parse_args()
    compilers = [shutil.which(cc) for cc in (args.source_cc, args.target_cc)]
    if any(cc is None for cc in compilers):
        parser.error("source or target compiler unavailable")
    result = validate(args.case_directory.resolve(), args.output.resolve(),
                      args.deployment_contract, *map(Path, compilers))
    path = save(args.output / "scoped-fence-order.json", result)
    print(path)


if __name__ == "__main__":
    main()
