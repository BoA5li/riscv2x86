"""Join compiler AST evidence to a complete translation frontend report."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from .automatic_batch_cli import inspect_entry_points
from .automatic_translation_command import compiler_authority_report
from .frontend_report_admission import validate_frontend_report
from .requirement_staging import atomic_json


def enrich(source, raw, output, *, clang, flags):
    validate_frontend_report(raw, require_current=True)
    source_bytes = source.read_bytes()
    _, functions = inspect_entry_points(
        source, clang=clang, inspection_flags=tuple(flags), translation_only=True,
    )
    if source.read_bytes() != source_bytes:
        raise ValueError("source changed during compiler evidence acquisition")
    report, joins = compiler_authority_report(
        json.loads(raw.read_text(encoding="utf-8")), source, functions, source_bytes=source_bytes,
    )
    atomic_json(output.with_name("compiler-fragment-joins.json"), {
        "schemaVersion": "riscv2x86.compiler-fragment-joins.v1",
        "sourceDigest": "sha256:" + sha256(source_bytes).hexdigest(),
        "clang": clang, "flags": list(flags), "joins": joins,
    })
    atomic_json(output, report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "raw", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    parser.add_argument("--clang", required=True)
    parser.add_argument("flags", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    flags = args.flags[1:] if args.flags[:1] == ["--"] else args.flags
    try:
        enrich(args.source, args.raw, args.output, clang=args.clang, flags=flags)
    except (OSError, ValueError) as exc:
        print(f"compiler evidence acquisition failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
