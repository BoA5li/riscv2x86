import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from riscv2x86_py import l2_compiler_interface as interface
from riscv2x86_py import l3_evidence_closure as closure
from riscv2x86_py.l3_route_prerequisites import route_scope, replay_scope
from riscv2x86_py.l3_scoped_policy import INTERFACE_SCOPE
from riscv2x86_py.translation_validation import ValidationLayerResult, ValidationLevel
from riscv2x86_py.validation_status import ValidationStatus, PreservationMode


@pytest.mark.parametrize("change", [
    "valid", "attempt", "candidate", "missing_binding", "scope", "mixed", "checks",
    "replay_inputs", "replay_path", "replay_missing", "replay_json", "replay_stale",
    "replay_downgrade", "replay_schema", "replay_mixed", "replay_stripped", "replay_null",
    "digest", "shell", "requirement", "functional", "prior", "finding",
])
def test_bound_interface_execution_and_replay(tmp_path, change):
    ids = [interface.identity({"test": i}) for i in range(6)]
    report = {"findings": [{"fragment": {"id": "f", "inputs": [{}], "hasAsmGoto": True},
              "translationOutcome": "emitted", "approvalArtifact": {
                  "compilerInterfaceContract": {"contractIdentity": ids[2]}}}]}
    manifest = interface.requirements(report)
    row, = manifest["requirements"]
    artifact = SimpleNamespace(fragment_id="f", preservation_mode=PreservationMode.ARCHITECTURE_EQUIVALENT)
    req = dict(fragmentId="f", findingId=row["findingId"])
    body = dict(schemaVersion=interface.RESULT, scope=INTERFACE_SCOPE, status="verified",
                reasonCodes=[], **req, requirementIdentity=row["requirementIdentity"],
                shellRelationIdentity=ids[2], attemptId=ids[0], candidateManifestId=ids[1],
                checks=[dict(property=k, status="verified") for k in row["requiredChecks"]])
    if change == "checks":
        body["checks"].pop()
    if change == "functional":
        artifact.preservation_mode = PreservationMode.FUNCTIONAL_EQUIVALENCE_ONLY
    for key, field in [("attempt","attemptId"), ("candidate","candidateManifestId"),
                       ("shell","shellRelationIdentity"), ("requirement","requirementIdentity"),
                       ("mixed","claimScope"), ("scope","scope"), ("finding","findingId")]:
        if change == key:
            body[field] = "architectural" if key in ("mixed","scope") else ids[4]
    layers = [dict(level="L"+str(i), status="verified", evidenceIdentity=ids[i]) for i in range(3)]
    layers[2].update(detail=json.dumps(body), evidenceIdentity=interface.identity(body))
    if change == "digest":
        layers[2]["evidenceIdentity"] = ids[5]
    if change == "prior":
        layers[1]["status"] = "inconclusive"
    prior = tuple(ValidationLayerResult(ValidationLevel(x["level"]), ValidationStatus(x["status"]),
                  x["evidenceIdentity"], x.get("detail","")) for x in layers)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    contract = {"deployment":{"inputs":{"report":str(path)}}}
    attempt = dict(attemptArtifactId=ids[0], validation=dict(layers=layers))
    evaluation = dict(candidateManifestId=ids[1], translationEvaluationLink=dict(l2Requirements=manifest))
    binding = tuple(ids[:2])
    if change == "missing_binding":
        binding = None
        del evaluation["candidateManifestId"]
    def live():
        return route_scope(prior, artifact, req, binding, report)
    def replay():
        return replay_scope(evaluation, attempt, artifact, req, contract)[1]
    if change.startswith("replay_"):
        assert live() == replay() == INTERFACE_SCOPE
        link = evaluation["translationEvaluationLink"]
        if change == "replay_inputs":
            contract["deployment"].clear()
        elif change == "replay_path":
            contract["deployment"]["inputs"]["report"] = None
        elif change == "replay_missing":
            path.unlink()
        elif change == "replay_json":
            path.write_text("not-json")
        elif change == "replay_stale":
            path.write_text('{"findings":[]}')
        elif change == "replay_schema":
            manifest["schemaVersion"] = "unknown"
        elif change == "replay_null":
            link["l2Requirements"] = None
        else:
            if change != "replay_mixed":
                link.clear()
            if change != "replay_downgrade":
                legacy = {"claimScope": "architectural"}
                layers[2].update(detail=json.dumps(legacy), evidenceIdentity=interface.identity(legacy))
        with pytest.raises(ValueError, match="l3.route"):
            replay()
        return
    for call in (live, replay):
        if change == "valid":
            assert call() == INTERFACE_SCOPE
        else:
            with pytest.raises(ValueError):
                call()


def test_interface_does_not_replace_l3_evidence():
    data = dict.fromkeys(closure._DIM_FIELDS, interface.identity({}))
    data.update(schemaVersion=closure.DIMENSION_SCHEMA, status="verified", unit="fragment",
                claimScope="architectural_intent", l2ClaimScope=INTERFACE_SCOPE,
                declaredLimitations=[], uncoveredEffects=[], reasonCodes=[])
    def parse():
        return closure.parse_dimension(dict(data, resultIdentity=closure.identity(data)))
    assert parse()["l2ClaimScope"] == INTERFACE_SCOPE
    data["sourceReportIdentity"] = ""
    with pytest.raises(ValueError):
        parse()
    data["sourceReportIdentity"] = interface.identity({})
    data["claimScope"] = "target_experiment_diagnostic"
    with pytest.raises(ValueError):
        parse()


def test_projection_workspace(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "experiment"))
    import phase462_projections as p
    class CompileStarted(Exception):
        pass
    def stop(*args):
        raise CompileStarted
    monkeypatch.setattr(p, "run", stop)
    monkeypatch.setattr(p, "driver", lambda fn: "driver")
    for side in ("source", "target"):
        with pytest.raises(CompileStarted):
            p.measure(tmp_path, {side+"Compiler": "cc"}, {}, {}, side, side.encode())
    for side in ("source", "target"):
        assert (tmp_path/side/"input.c").read_text() == side
        with pytest.raises(FileExistsError):
            p.measure(tmp_path, {}, {}, {}, side, b"replacement")


@pytest.mark.parametrize("kind", ["control", "atomic", "lrsc", "joint"])
def test_specialized_route_reaches_receipt_only_after_binding(kind, tmp_path, monkeypatch):
    from importlib import import_module
    from riscv2x86_py import l3_intent_ingress
    from riscv2x86_py.translation_validation import ValidationProfile

    route = import_module("riscv2x86_py.l3_" + kind + "_route")
    path = tmp_path / "report.json"
    report = {"findings": [{"fragment": {"id":"x"}, "translationOutcome":"emitted"}]}
    path.write_text(json.dumps(report))
    row, = interface.requirements(report)["requirements"]
    req = dict(fragmentId="x", findingId=row["findingId"], eligibilityStatus="eligible")
    digest = route.digest(path)
    binding = (digest, interface.identity({"manifest":1}))
    body = dict(schemaVersion=interface.RESULT, scope=INTERFACE_SCOPE, fragmentId="x",
                findingId=req["findingId"], requirementIdentity=row["requirementIdentity"],
                attemptId=binding[0], candidateManifestId=binding[1], shellRelationIdentity=digest,
                status="verified", reasonCodes=[], checks=[dict(property="compiler_visibility",status="verified")])
    prior = tuple(ValidationLayerResult(ValidationLevel("L"+str(i)), ValidationStatus.VERIFIED,
                    interface.identity(body) if i == 2 else digest, json.dumps(body) if i == 2 else "")
                  for i in range(3))
    monkeypatch.setattr(route, "backend_validate", lambda path: {})
    monkeypatch.setattr(route, "parse_l3_requirement_manifest", lambda doc: SimpleNamespace(requirements=[req]))
    calls = []
    def receipt(*args):
        calls.append(True)
        raise ValueError("receipt-stop")
    monkeypatch.setattr(l3_intent_ingress, "validate_receipt", receipt)
    validate = route.build_route(dict(schemaVersion=route.SCHEMA, sourcePath="", targetPath="",
        reportPath=str(path), backendPath=str(path), backendDigest=digest, cacheModel=None,
        workDirectory=str(tmp_path), sampleCount=None, timeoutSeconds=1, clang="clang"))
    for pair in (None, binding):
        result = validate(validation_plan=SimpleNamespace(profile=ValidationProfile.MICROARCH),
            prior_layer_results=prior, source_program_artifact=None, target_program_artifact=None,
            translation_artifact=SimpleNamespace(fragment_id="x",preservation_mode=PreservationMode.ARCHITECTURE_EQUIVALENT),
            l3_requirement_manifest={}, l3_attempt_binding=pair)
        assert result.status is ValidationStatus.INCONCLUSIVE
        assert bool(calls) == bool(pair)
        assert ("receipt-stop" in result.detail) == bool(pair)


@pytest.mark.parametrize("change", ["valid", "foreign", "unknown", "mixed", "missing"])
def test_legacy_replay_scope(change):
    from riscv2x86_py.l2_eligibility import classify_l2_requirements
    manifest = classify_l2_requirements({"findings": [
        {"fragment": {"id": "f"}, "translationOutcome": "emitted"}]})
    link = {"l2Requirements": manifest}
    body = {"claimScope": "architectural"}
    req = dict(fragmentId="f", findingId="finding:0:f")
    if change == "foreign":
        req["fragmentId"] = "other"
    if change == "unknown":
        manifest["schemaVersion"] = "unknown"
    if change == "mixed":
        body["attemptId"] = interface.identity({})
    if change == "missing":
        link.clear()
    layers = [dict(level="L"+str(i), status="verified", evidenceIdentity=interface.identity(i),
                   detail=json.dumps(body)) for i in range(3)]
    def replay():
        return replay_scope(dict(translationEvaluationLink=link),
                            dict(validation=dict(layers=layers), attemptArtifactId=interface.identity(0)),
                            SimpleNamespace(fragment_id="f"), req, {"deployment": {}})[1]
    if change == "valid":
        assert replay() == "architectural"
    else:
        with pytest.raises(ValueError):
            replay()


@pytest.mark.parametrize("scope", [INTERFACE_SCOPE, "architectural"])
def test_joint_dimension_preserves_prior_scope(monkeypatch, scope):
    from riscv2x86_py import l3_joint_route as route
    monkeypatch.setattr(route, "comparison", lambda reports: dict(status="verified", reasonCodes=[]))
    monkeypatch.setattr(route, "close_fragment", lambda req, items, **kw: items)
    prop = dict(dimension="access_pattern", propertyId="memory.fragment-access", unit="fragment")
    req = dict(fragmentId="f", programId="p", requiredProperties=[prop],
               requirementIdentity="req", profileIdentity="profile")
    reports = {side: dict(environment={}) for side in ("source", "target")}
    program = SimpleNamespace(artifact_digest="program")
    prior = [SimpleNamespace(evidence_identity=str(i)) for i in range(3)]
    items, _ = route.fragment_result(req, dict(groupIdentity="group"), reports,
        SimpleNamespace(identity="artifact"), program, program, prior, scope)
    item, = items
    assert item["l2ClaimScope"] == scope
    assert item["l2EvidenceIdentity"] == "2"
    assert item.pop("resultIdentity") == route.identity(item)
