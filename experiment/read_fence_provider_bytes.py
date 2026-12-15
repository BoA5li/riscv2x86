"""Read bounded provider ELF ranges and report associated relocations."""
import argparse
import json
from pathlib import Path

from audit_fence_access_scope import mapped_read_evidence
from prepare_fence_context_candidate import digest
from riscv2x86_py.native_elf_runtime import parse


def read_ranges(raw, expected_digest, ranges):
    if digest(raw) != expected_digest:
        raise ValueError("provider ELF digest mismatch")
    elf = parse(raw, include_mappings=True)
    result = []
    for address, size in ranges:
        if address < 0 or not 1 <= size <= 4096:
            raise ValueError("invalid bounded ELF range")
        mapping = mapped_read_evidence(elf, address, size)
        offset = mapping["fileOffset"]
        if offset is None or not 0 <= offset <= len(raw) - size:
            raise ValueError(f"range is not uniquely file backed: {address:#x}+{size:#x}")
        result.append({"address": address, "size": size,
                       "fileBytes": raw[offset:offset + size].hex(), "mapping": mapping,
                       "relocationsStartingInRange": [
                           row for row in elf["relocations"] if address <= row["offset"] < address + size
                       ]})
    return {"providerDigest": expected_digest, "ranges": result,
            "scope": "elf-file-bytes-and-relocation-metadata",
            "semanticApproval": False, "publicationAllowed": False}


def parse_range(value):
    try:
        address, size = value.split(":", 1)
        return int(address, 0), int(size, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected address:size") from exc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provider", type=Path, required=True)
    parser.add_argument("--digest", required=True)
    parser.add_argument("--range", action="append", type=parse_range, required=True)
    args = parser.parse_args()
    print(json.dumps(read_ranges(args.provider.read_bytes(), args.digest, args.range), indent=2))


if __name__ == "__main__":
    main()
