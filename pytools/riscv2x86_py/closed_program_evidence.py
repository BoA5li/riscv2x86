"""Audit existing closed-program evidence without rerunning the guest."""
import json
from pathlib import Path

from . import fence_program_validation as fence, l2_compiler_interface as interface
from .closed_program import CONTRACT, SIDES, approved
from .closed_program_intent import checked_row, invocation
from .l3_trace_support import digest, identity


def require(condition, reason):
    if not condition:
        raise ValueError("closed-program.audit." + reason)


def check_trace(directory, side, trace, build, outputs, sysroot):
    binary, region, mechanism = build
    require(trace["region"] == region and trace["mechanism"] == mechanism, "machine")
    command = json.loads((directory / "trace.json").read_bytes())
    argv = command["command"]
    tracefile = directory / "pc.log"
    prefix = [argv[0], argv[1], "-d", "exec,nochain", "-D", str(tracefile)]
    if side == "target":
        require(trace["cpu"] == fence.X86_TRACE_CPU, "cpu")
    expected = fence.trace_command(side, binary, sysroot)
    require(command["returncode"] == 0 and argv[0] == expected[0]
            and argv[1] in ("-singlestep", "-one-insn-per-tb")
            and argv == prefix + list(map(str, expected[1:])), "command")
    for ch in ("stdout", "stderr"):
        require(digest(directory / ("trace." + ch)) == outputs[ch], "output")
    require(digest(tracefile) == trace["traceDigest"], "trace-digest")
    with tracefile.open(errors="replace") as stream:
        report = {"unfiltered": True}
        count = fence.hits(stream, region, report=report, binary=binary)
    require(type(trace.get("bypasses")) is int and trace["bypasses"] == report["bypasses"], "bypass-count")
    require(type(trace["executions"]) is int and count == trace["executions"] and count > 0, "hits")
    return count


def check_invocation(row, layers, data):
    require([x["level"] for x in layers] == ["L0", "L1", "L2", "L3"]
            and all(x["status"] == "verified" for x in layers[:3]), "invocation-chain")
    build = json.loads(layers[0]["detail"])
    require(identity(build) == layers[0]["evidenceIdentity"]
            and identity(data) == layers[3]["evidenceIdentity"]
            and build["context"]["fragmentId"] == row["fragmentId"], "invocation-subject")
    expected = invocation(row, build, [x["evidenceIdentity"] for x in layers[:3]])
    require(data.get("providerInvoked") is True
            and all(data.get(k) == v for k, v in expected.items()), "invocation")


def audit(result, work):
    plan = result["validationPlan"]
    require(plan["experimentContractId"] == CONTRACT and plan["profile"] == "microarch"
            and result["status"] == "verified" and result["validationUnit"] == "program", "plan")
    attempt, = result["attempts"]
    layers = attempt["validation"]["layers"]
    require(attempt["translationOutcome"] == "emitted" and attempt["status"] == "verified"
            and [x["level"] for x in layers] == ["L0", "L1", "L2", "L3"]
            and all(x["status"] == "verified" for x in layers), "layers")
    build, outputs, _, data = [json.loads(x["detail"]) for x in layers]
    require(all(identity(body) == layers[i]["evidenceIdentity"]
                for i, body in ((0, build), (1, outputs), (3, data)))
            and data["priorEvidence"] == [x["evidenceIdentity"] for x in layers[:3]], "chain")
    scope = build["context"]
    rid = build["requirementIdentity"]
    require(rid == data["requirementIdentity"] == identity({
        "contract": CONTRACT, "build": {k: v for k, v in build.items() if k != "requirementIdentity"}})
        and build == json.loads((work / "closed-build.json").read_bytes())
        and data["scope"] == scope and data["method"] == "bounded-qemu-pc-trace"
        and data["physicalMemoryOrderMeasured"] is False and data["productionAcceptanceClaimed"] is False,
        "scope")
    sidecar, = work.rglob("*.l3-requirements.json")
    report = Path(str(sidecar).removesuffix(".l3-requirements.json"))
    link = result["translationEvaluationLink"]
    raw = json.loads(sidecar.read_bytes())
    report_bytes = report.read_bytes()
    payload = json.loads(report_bytes)
    row = checked_row(payload, raw)
    require(raw == link["l3Requirements"] and digest(sidecar) == link["l3RequirementManifestDigest"]
            and row["fragmentId"] == scope["fragmentId"] == attempt["fragmentId"]
            and row["findingId"] == attempt["findingId"], "manifest")
    check_invocation(row, layers, data)
    finding, = payload["findings"]
    approval = finding["approvalArtifact"]
    from . import immutable_sync as sync
    immutable = scope.get("deploymentContract") == sync.DOMAIN
    if immutable:
        sync.check(approval, sync.MARKER)
        for key in ("manifest", "harness"):
            require(digest(scope["driver"][key+"Path"]) == scope["driver"][key+"Digest"], "driver")
    require(approved(report) and approval["orderingProofScope"] == scope
            and approval["rendererSemanticContractId"] == (sync.SEMANTIC if immutable else fence.MFENCE)
            and scope["scopeIdentity"] in approval["constraintsId"]
            and finding["fragment"]["id"] == row["fragmentId"]
            and finding["translationOutcome"] == "emitted", "approval")
    manifest = interface.load_candidate_artifact_manifest(work / "candidate-artifact-manifest.json")
    require(manifest.manifest_id == result["candidateManifestId"]
            and manifest.translated_report_digest == interface._digest_bytes(report_bytes)
            and [e.attempt_artifact_id for e in manifest.edits] == [attempt["attemptArtifactId"]], "candidate")
    checks = interface.audit_checks(result, link["l2Requirements"]["requirements"])
    require(link["l2Requirements"] == interface.requirements(payload)
            and checks["required"] == checks["verified"] > 0, "interface")
    require(len(build["inputs"]) == 3 and build["inputs"][str(report)] == digest(report)
            and all(digest(p) == h for p, h in build["inputs"].items()), "inputs")
    binaries = {s: work / s / "plain" for s in SIDES}
    for side, binary in binaries.items():
        artifact = result[side + "ProgramArtifact"]
        require(Path(artifact["artifact_path"]) == binary and
                digest(binary) == artifact["artifact_digest"] == build["binaryDigests"][side], "binary")
    builds = fence.checked_regions(work, binaries, scope)
    counts = [check_trace(work / s, s, data["traces"][s], builds[s], outputs, build["sysroot"]) for s in SIDES]
    require(counts[0] == counts[1], "execution-count")
    return dict(status="verified", claimScope=("bounded_immutable_instruction_stream" if immutable else "bounded_closed_program_fence"),
                fragmentId=row["fragmentId"], requirementIdentity=row["requirementIdentity"],
                buildRequirementIdentity=rid,
                evidenceIdentity=layers[3]["evidenceIdentity"], executions=counts[0],
                method=data["method"], productionAcceptanceClaimed=False,
                physicalMemoryOrderMeasured=False)
