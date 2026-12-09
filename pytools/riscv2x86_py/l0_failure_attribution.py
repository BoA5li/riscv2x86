"""Evidence for L0 failure attribution, independent of the acceptance policy."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re


_PROMOTED_WARNING = re.compile(
    r"^.+:\d+:\d+: (?:fatal )?error: .+ \[-Werror,-W[^\]]+\]$")
_COMPILER_ERROR = re.compile(r"\b(?:fatal )?error:")
_LINE_MARKER = re.compile(r'^\s*#\s*(?:line\s+)?(\d+)\s+"([^"]+)"')
_UNDEFINED = re.compile(r"undefined symbol:\s*([A-Za-z_][A-Za-z0-9_]*)(?=[\s,]|$)")


def warning_baseline(failure, source, target, *, runner, timeout):
    """Probe the original CPP bytes with the failed target compiler and flags."""
    errors = [line.strip() for line in failure["stderr"].splitlines()
              if _COMPILER_ERROR.search(line) and not line[:1].isspace()]
    warnings = Counter(line for line in errors if _PROMOTED_WARNING.fullmatch(line))
    argv = failure["arguments"]
    # Match the reference builder's exact compile command shape. A syntax-only
    # comparison can corroborate front-end diagnostics even if RV64 asm defeats
    # target code generation. It supplies no target build or acceptance evidence.
    if (failure["stage"] != "compile" or failure["cell"] == "source-rv64"
            or not warnings or failure["timedOut"] or source.suffix != ".i"
            or not argv or argv[1:2] != ["-c"] or argv[-3:-1] != [str(target), "-o"]):
        return None
    probe = [argv[0], "-fsyntax-only", *argv[2:-3], str(source)]
    record = {"arguments": probe, "directory": failure["directory"]}
    try:
        result = runner(probe, Path(record["directory"]), timeout)
    except OSError as exc:
        return {**record, "status": "unavailable", "stderr": str(exc)}
    record.update(returnCode=result.returncode, timedOut=result.timed_out, stderr=result.stderr)
    if result.timed_out or result.returncode < 0:
        return {**record, "status": "unavailable"}
    baseline = Counter(line.strip() for line in result.stderr.splitlines()
                       if _PROMOTED_WARNING.fullmatch(line.strip()))
    matched = warnings & baseline
    unmatched = warnings - baseline
    status = "all_reported_errors_reproduced" if sum(matched.values()) == len(errors) else (
        "some_warnings_reproduced" if matched else "no_matching_warnings_observed")
    return {**record, "status": status, "matched": sorted(matched.elements()),
            "unmatched": sorted(unmatched.elements())}


def loader_symbol(stderr):
    match = _UNDEFINED.search(stderr)
    return match[1] if match else None


def _symbol_sites(path, symbol):
    raw = path.read_bytes()
    call = re.compile(r"\b" + re.escape(symbol) + r"\s*\(")
    filename, number = str(path), 1
    sites = []
    for line in raw.decode(errors="replace").splitlines():
        marker = _LINE_MARKER.match(line)
        if marker:
            number, filename = int(marker[1]), marker[2]
            continue
        if call.search(line):
            sites.append((filename, number, line.strip()))
        number += 1
    return Counter(sites), "sha256:" + sha256(raw).hexdigest()


def preprocessed_symbol_origin(source, target, symbol):
    """Compare call text at preserved logical locations in frozen CPP inputs."""
    try:
        before, source_digest = _symbol_sites(source, symbol)
        after, target_digest = _symbol_sites(target, symbol)
    except OSError:
        return None
    if not before or before != after:
        return None
    return {
        "status": "same_call_text_in_source_and_target",
        "sourceInput": {"path": str(source), "digest": source_digest},
        "targetInput": {"path": str(target), "digest": target_digest},
        "locations": [{"file": file, "line": number, "text": text, "count": count}
                      for (file, number, text), count in sorted(before.items())],
    }
