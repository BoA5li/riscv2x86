import json
from types import SimpleNamespace

import pytest

from riscv2x86_py import l3_experiment_runner as runner
from riscv2x86_py import l3_qemu_memory_route as memory
from riscv2x86_py import native_project_intent as routing
from riscv2x86_py.l2_compiler_interface import RESULT, identity
from riscv2x86_py.l3_cache_model import DEFAULT
from riscv2x86_py.l3_execution_context import L3ExecutionContext
from riscv2x86_py.l3_intent_requirements import _hash, classify_l3_requirements
from riscv2x86_py.l3_provider_resolution import REGISTRY_SCHEMA, build_l3_capability_registry_validator
from riscv2x86_py.l3_scoped_policy import CLAIM_SCOPE, INTERFACE_SCOPE, POLICY
from riscv2x86_py.native_project_comparison import PROCESS_POLICY
from riscv2x86_py.translation_validation import (
    ProgramArtifact, ValidationLayerResult, ValidationLevel, ValidationPlan, ValidationProfile,
)
from riscv2x86_py.validation_status import ValidationStatus

from .test_l3_experiment_runner import PROOF, _report, _write
from .test_l3_intent_requirements import RELATION, finding, profile
from .test_l3_memory_trace import contract as cache_contract, intent as cache_intent
from .test_l3_provider_resolution import _provider


def _seal(raw):
    return dict(raw, profileIdentity=_hash({k: v for k, v in raw.items() if k != "profileIdentity"}))


def test_project_scope_selects_per_finding_and_preserves_original_intent():
    cache, _, cached = cache_intent(DEFAULT)
    plain = _seal(dict(profile("plain", "memory_access", dimension="access_pattern"),
                       intentKind="none", experimentClasses=[], requiredProperties=[],
                       approvedTargetRelationIdentity=""))
    report = {"findings": [
        finding("scalar"),
        finding("plain", plain),
        finding("branch", profile("branch", "control_flow", dimension="control_flow")),
        finding("atomic", profile("atomic", "synchronization", dimension="synchronization")),
        cached,
    ]}
    manifest, route, descriptor = routing.contracts(report, "environment", scoped=True)
    assert route["policy"] == POLICY and route["L3Requested"]
    assert descriptor["config"]["scopePolicy"] == POLICY
    decisions = route["fragmentDecisions"]
    assert [row["status"] for row in decisions] == [
        "inconclusive", "not_applicable", "outside_scope", "outside_scope", "required",
    ]
    assert manifest["requirements"][-1]["requiredProperties"] == cache["requiredProperties"]
    assert [p["dimension"] for p in decisions[-1]["requiredProperties"]] == ["cache_model"]
    assert [p["dimension"] for p in decisions[-1]["evidenceOnlyProperties"]] == ["access_pattern"]
    for rows, status in (([report["findings"][0]], "intent-missing"),
                         ([report["findings"][1]], "explicit-no-L3-intent"),
                         (report["findings"][2:4], "no-in-scope-L3-property")):
        _, route, descriptor = routing.contracts({"findings": rows}, "environment", scoped=True)
        assert route["status"] == status
        assert not route["L3Requested"] and descriptor is None


def _registry(providers, factories, *, caps=()):
    return build_l3_capability_registry_validator(
        {"schemaVersion": REGISTRY_SCHEMA, "scopePolicy": POLICY,
         "providers": providers, "executionProfile": "rv64-to-x86",
         "sourceCapabilities": list(caps), "targetCapabilities": list(caps),
         "environmentId": "environment"}, factories,
    )


def _inputs(tmp_path, profile_data, manifest, plan_id, experiment_id, *, attempt_id=PROOF):
    row, = manifest["requirements"]
    interface = {
        "schemaVersion": RESULT, "fragmentId": row["fragmentId"], "findingId": row["findingId"],
        "status": "verified", "scope": INTERFACE_SCOPE, "reasonCodes": [],
        "checks": [{"property": "compiler_visibility", "status": "verified"}],
        "attemptId": attempt_id, "candidateManifestId": PROOF, "shellRelationIdentity": PROOF,
        "requirementIdentity": PROOF,
    }
    prior = (
        ValidationLayerResult(ValidationLevel.L0, ValidationStatus.VERIFIED, PROOF),
        ValidationLayerResult(ValidationLevel.L1, ValidationStatus.VERIFIED, RELATION),
        ValidationLayerResult(ValidationLevel.L2, ValidationStatus.VERIFIED, identity(interface),
                              json.dumps(interface)),
    )
    programs = []
    for side in ("source", "target"):
        path = tmp_path / side
        path.write_bytes(side.encode())
        programs.append(ProgramArtifact(side, str(path), "executable",
                                        runner._file_digest(path), PROOF))
    return dict(
        prior_layer_results=prior, l3_attempt_binding=(PROOF, PROOF),
        l3_intent_profile=profile_data, l3_requirement_manifest=manifest,
        source_program_artifact=programs[0], target_program_artifact=programs[1],
        validation_plan=ValidationPlan("plan", ValidationProfile.MICROARCH, "qemu", "native",
                                       0, 10, "registry", experiment_id),
        target_environment={"environmentId": "environment"}, comparison_policy=PROCESS_POLICY,
        l3_plan_directory=str(tmp_path / "plans"),
        l3_execution_context=L3ExecutionContext.create(*programs),
        translation_artifact=SimpleNamespace(fragment_id=row["fragmentId"],
            proof_identity=row["proofIdentity"], translation_plan_id=plan_id, identity=RELATION),
    )


def _timing_case(tmp_path, *, duplicate_functional_checks=False):
    raw = profile("timed", "performance_trend", dimension="performance_trend")
    raw["experimentClasses"] = ["control_flow", "performance_trend"]
    raw["intentKind"] = "composite"
    raw["requiredProperties"].insert(
        0, {"propertyId": "old-branch", "dimension": "control_flow", "unit": "fragment"})
    raw["notClaimedProperties"] = ["cross-ISA-absolute-cycle-equality-not-claimed"]
    raw["producer"]["proofIdentity"] = PROOF
    raw = _seal(raw)
    manifest = classify_l3_requirements({"findings": [finding("timed", raw)]}).to_dict()
    row, = manifest["requirements"]
    path, digest, contract = _write(
        tmp_path, schemaVersion=runner.EXPERIMENT_CONTRACT_BOUND_SCHEMA,
        intentProfileIdentity=raw["profileIdentity"], requirementIdentity=row["requirementIdentity"],
        approvedTargetRelationIdentity=RELATION, programId=raw["programId"],
        requiredAccessPattern=[], requiredControlFlow=[] if not duplicate_functional_checks else [
            {"eventId": "branch", "kind": "branch", "subject": "input", "outcome": "taken",
             "orderingPredecessors": []}],
        requiredSyncSemantics=[], experimentClasses=["statistical"],
        knownNonEquivalences=raw["notClaimedProperties"],
    )
    provider = _provider(path, digest)
    provider["config"].update(
        schemaVersion=runner.EXPERIMENT_RUNNER_SCHEMA, comparisonPolicy=PROCESS_POLICY,
        baseL2Kind="compiler-interface", baseL2Runner=None, timeoutSeconds=10,
        sourceRunnerId="source", targetRunnerId="target",
    )
    provider.update(
        experimentClasses=["performance_trend"], propertyDimensions=["performance_trend"],
        sourceCapabilities=raw["sourceCapabilities"], targetCapabilities=raw["targetCapabilities"],
    )
    return raw, manifest, path, digest, contract, provider


@pytest.mark.parametrize("scenario,expected,calls", [
    ("valid", ValidationStatus.VERIFIED, ["source", "target"]),
    ("reversed", ValidationStatus.FAILED, ["source", "target"]),
    ("uncertain", ValidationStatus.INCONCLUSIVE, ["source", "target"]),
    ("uncertain-source-reversed-target", ValidationStatus.FAILED, ["source", "target"]),
    ("missing", ValidationStatus.INCONCLUSIVE, []),
    ("stale-l2", ValidationStatus.INCONCLUSIVE, []),
    ("old-duplicate", ValidationStatus.INCONCLUSIVE, []),
])
def test_scoped_registry_validates_timing_without_legacy_l2(
        tmp_path, monkeypatch, scenario, expected, calls):
    raw, manifest, path, digest, contract, provider = _timing_case(
        tmp_path, duplicate_functional_checks=scenario == "old-duplicate")
    actual = []

    def command(_argv, body, _timeout):
        request = json.loads(body)
        actual.append(request["side"])
        bad = {"reversed": "statistics", "uncertain": "ambiguous-statistics"}.get(scenario)
        report = _report(request, bad=bad)
        if scenario == "uncertain-source-reversed-target":
            if request["side"] == "source":
                samples = report["metricSamples"]["rv-cycle-domain"]
                samples["treatment"] = samples["baseline"]
            else:
                report = _report(request, bad="statistics")
        # Scoped timing has no functional observation schema dependency.
        report.pop("logicalAccesses")
        report["controlFlow"] = "unused diagnostic field"
        report["executionBinding"] = request["executionBinding"]
        return runner.CommandResult(0, json.dumps(report))

    def unexpected(*_args, **_kwargs):
        pytest.fail("scoped L3 must not rerun a functional validator")

    monkeypatch.setattr(runner, "run_l2_effect_trace_differential", unexpected)
    validator = _registry([] if scenario == "missing" else [provider],
        {"l3-experiment-contract": lambda config: runner.build_l3_experiment_validator(
            runner.load_l3_experiment_runner_config(config))},
        caps=(*raw["sourceCapabilities"], *raw["targetCapabilities"]))
    kwargs = _inputs(tmp_path, raw, manifest, contract.translation_plan_id, contract.experiment_id,
                     attempt_id=RELATION if scenario == "stale-l2" else PROOF)
    result = validator(**kwargs, l3_command_runner=command)
    assert result.status is expected, result.detail
    assert actual == calls
    if scenario == "valid":
        detail = json.loads(result.detail)
        fragment = detail["fragmentResult"]
        dimension, = fragment["dimensionResults"].values()
        assert dimension["claimScope"] == CLAIM_SCOPE and dimension["l2ClaimScope"] == INTERFACE_SCOPE
        assert dimension["dimension"] == "performance_trend"
    elif scenario == "missing":
        assert "l3.provider.missing" in result.detail
    elif scenario == "stale-l2":
        assert "l3.scope.invalid-compiler-interface-evidence" in result.detail
    elif scenario == "old-duplicate":
        assert "l3.scope.provider-contract-outside-scope" in result.detail


@pytest.mark.parametrize("scenario,expected", [
    ("agreement", ValidationStatus.VERIFIED),
    ("model-mismatch", ValidationStatus.FAILED),
    ("unattributed", ValidationStatus.INCONCLUSIVE),
])
def test_scoped_cache_closes_only_model_and_replays_both_traces(
        tmp_path, monkeypatch, scenario, expected):
    raw, manifest, _ = cache_intent(DEFAULT)
    payload = cache_contract(DEFAULT)
    path = tmp_path / "contract.json"
    backend = tmp_path / "backend.json"
    backend.write_text("{}")
    payload.update(backendPath=str(backend), backendDigest=runner._file_digest(backend))
    path.write_text(json.dumps(payload))
    digest = runner._file_digest(path)
    provider = _provider(path, digest, validator="l3-qemu-memory-trace")
    provider.update(experimentClasses=["cache_model"], propertyDimensions=["cache_model"],
                    sourceCapabilities=raw["sourceCapabilities"],
                    targetCapabilities=raw["targetCapabilities"],
                    contractSchemas=[payload["schemaVersion"]])
    provider["config"].update(schemaVersion=memory.RUNNER_SCHEMA, timeoutSeconds=10)
    deployment = {"deploymentIdentity": PROOF, "functionScope": {},
                  "sides": {side: {"region": {}, "executionArtifact": {"artifactPath": side}}
                            for side in ("source", "target")}}
    monkeypatch.setattr(memory, "validate_backend", lambda _: {
        "sourceExecutor": "/bin/true", "targetExecutor": "/bin/true",
        "sourceRunnerArguments": [], "targetRunnerArguments": [],
    })
    monkeypatch.setattr(memory, "validate_deployment", lambda *_: deployment)
    monkeypatch.setattr(memory, "parse_objects", lambda *_: [])
    def capture(_backend, side, _path, _region, work, *_rest):
        work.mkdir(parents=True)
        (work / "execute.command.json").write_text('{"stderr": ""}')
        return side, "", {"token": "fixture"}

    reports = {side: {"side": side, "events": [{"offset": 24, "size": 8, "access": "read"}],
                      "environment": {"fixture": side}, "reasonCodes": []}
               for side in ("source", "target")}
    if scenario == "model-mismatch":
        reports["target"]["events"][0].update(offset=60)
    if scenario == "unattributed":
        reports["target"]["reasonCodes"] = ["L3_TRACE_OBJECT_BOUNDS_MISMATCH:0"]
    monkeypatch.setattr(memory, "capture", capture)
    monkeypatch.setattr(memory, "report_from_capture", lambda side, *_, **__: reports[side])
    replayed = []
    def replay(_detail, _contract, _source, _target, *, scoped=False):
        replayed.append(scoped)
        return reports

    monkeypatch.setattr(memory, "replay_reports", replay)
    validate = _registry([provider], {"l3-qemu-memory-trace": memory.build_observer},
                         caps=raw["sourceCapabilities"])
    kwargs = _inputs(tmp_path, raw, manifest, payload["translationPlanId"], payload["experimentId"])
    result = validate(**kwargs)
    assert result.status is expected, result.detail
    detail = json.loads(result.detail)
    observed = json.loads(detail["providerDetail"])
    assert observed["fragmentResult"]["requiredProperties"] == ["cache.fragment-stream-model"]
    assert not observed["physicalMicroarchitectureClaimed"]
    assert replayed == ([True, True] if scenario == "agreement" else [True])


def test_cache_comparison_uses_object_relative_traces_without_requiring_same_access_pattern():
    base = [{"objectBase": "1000", "objectSize": 128}]
    spec = {"objectId": "object", "offset": 0, "width": 8, "access": "read"}
    accesses = [{"sample": 0, "address": 0x1040, "size": 8, "access": "read"}]
    assert memory.normalize(accesses, base, spec)[1]
    normalized, reasons = memory.normalize(accesses, base, spec, cache_model_only=True)
    assert normalized[0]["offset"] == 64 and reasons == []
    accesses[0]["address"] = 0x1080
    assert memory.normalize(accesses, base, spec, cache_model_only=True)[1] == [
        "L3_TRACE_OBJECT_BOUNDS_MISMATCH:0"
    ]
