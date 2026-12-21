"""Prepare the frozen corpus or check the output of automatic_batch_cli."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import zipfile

ARCHIVE = Path(__file__).resolve().parent / "corpus/rv64-semantic-corpus-400.zip"
PREFIX = "rv64-semantic-corpus-400/"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--summarize", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    with zipfile.ZipFile(ARCHIVE) as corpus:
        manifest = corpus.read(PREFIX + "manifest.json")
        rows = json.loads(manifest)["programs"]
        names = {f"case_{n:03d}" for n in range(1, 401)}
        suites = Counter(r["suite"] for r in rows)
        if (len(rows) != 400 or {r["file"] for r in rows} != {"seeds/" + n + ".c" for n in names}
                or suites != {"portable": 345, "form_probe": 45, "environment": 10}):
            raise ValueError("Unexpected corpus manifest")
        sources = {}
        for row in rows:
            data = corpus.read(PREFIX + row["file"])
            if sha256(data).hexdigest() != row["sha256"]:
                raise ValueError(row["file"])
            sources[Path(row["file"]).stem] = data
    print("Verified source digests", len(sources), suites)
    inputs = root / "input"
    if not args.summarize:
        inputs.mkdir(parents=True)
        (root / "manifest.json").write_bytes(manifest)
        for name, data in sources.items():
            (inputs / (name + ".c")).write_bytes(data)
        return
    if (root / "manifest.json").read_bytes() != manifest or any(
            (inputs / (name + ".c")).read_bytes() != data for name, data in sources.items()):
        raise ValueError("Experiment inputs changed")
    batch = root / "batch"
    report = json.loads((batch / "batch-evaluation.json").read_bytes())
    results = report["cases"]
    by_id = {r["caseId"]: r for r in results}
    if len(results) != 400 or set(by_id) != names or report["caseCount"] != 400:
        raise ValueError(("Missing or unexpected cases", sorted(names ^ set(by_id))))
    counts = Counter(r["status"] for r in results)
    if counts != report["statusCounts"]:
        raise ValueError("Batch status totals inconsistent")
    groups = {s: Counter() for s in suites}
    details = []
    for row in rows:
        name = Path(row["file"]).stem
        result = by_id[name]
        if not (batch / result["resultPath"]).is_file():
            raise ValueError("Missing result for " + name)
        groups[row["suite"]][result["status"]] += 1
        details.append(dict(suite=row["suite"], **{k: result.get(k) for k in (
            "caseId", "status", "translationOutcomes", "evaluationDisposition", "programValidationLevels",
            "reasonCodes", "resultPath", "orchestrationFailure")}))
    (root / "cases-400.json").write_text(json.dumps(details, indent=2))
    print(json.dumps(dict(batchIdentity=report["batchIdentity"], statusCounts=counts, bySuite=groups,
                          levels=report["programValidationCounts"],
                          dispositions=Counter(r["evaluationDisposition"] for r in results),
                          interface=report["l2CoverageDiagnostics"]["interfaceCheckCounts"]), indent=2))


if __name__ == "__main__":
    main()
