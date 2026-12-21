"""Resolve scoped obligations into standard evaluation requests and layers."""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys

from . import fence_program_validation as fence
from .fence_context import ISOLATED
from .immutable_sync import DOMAIN, combined
from .l3_trace_support import digest, identity, save

CONTRACT = "bounded-closed-program-fence.v1"
SIDES = ("source", "target")


def read(path):
    return Path(path).read_text(encoding="utf-8")


def approved(report):
    return approved_findings(json.loads(read(report))["findings"])


def approved_findings(findings):
    """Use the same contract selection before staging and at request resolution."""
    scoped = [f for f in findings if ((f.get("approvalArtifact") or {}).get(
        "orderingProofScope") or {}).get("deploymentContract") in (ISOLATED, DOMAIN)]
    if not scoped:
        return False
    if len(findings) != 1 or scoped[0]["approvalArtifact"].get("proofStatus") != "approved":
        raise ValueError("closed-program.invalid-approval")
    return True


def specs(plan_path, clang, sysroot, backend=None, *, timeout=600):
    from .evaluation import BuildSpec
    from .l2_compiler_interface import descriptor
    save(plan_path, dict(schemaVersion="riscv2x86.validation-plan.v1", planId=CONTRACT,
                         profile="microarch", sourceRunner="qemu", targetRunner="native",
                         seed=20260910, timeoutSeconds=timeout, runtimeRegistryVersion="auto-registry-v1",
                         experimentContractId=CONTRACT))
    config = dict(source="${SOURCE_PATH}", target="${TARGET_PATH}", report="${TRANSLATED_REPORT}",
                  work="${WORK_DIR}", clang=str(clang), sysroot=str(sysroot),
                  backend=str(Path(backend).resolve()) if backend else "")
    validators = {level: {"type": "closed-program-layer", "config": dict(config, level=level)}
                  for level in ("L0", "L1", "L3")}
    validators["L2"] = descriptor()
    registry = dict(schemaVersion="riscv2x86.validation-runtime-registry.v2",
                    version="auto-registry-v1", validators=validators)

    def build(side):
        return BuildSpec("closed-" + side, "executable", side + "/plain",
                         (sys.executable, "-m", "riscv2x86_py.closed_program", side,
                          config[side], config["report"], "${OUTPUT}"))

    return dict(validation_plan=str(plan_path), runtime_registry_template=registry,
                source_build=build("source"), target_build=build("target"),
                comparison_policy="riscv2x86.comparison-policy.architectural.v1")


def resolve_request(request, report, replay):
    if not approved(report):
        return request
    if (request.validation_unit != "program" or request.translation_artifacts
            or "L3" in request.runtime_registry_template["validators"]):
        raise ValueError("closed-program.conflicting-contract")
    cmd = request.translation_command
    finding, = json.loads(read(report))["findings"]
    scope = finding["approvalArtifact"]["orderingProofScope"]
    if scope.get("deploymentContract") == DOMAIN:
        if ("--closed-program" not in cmd or cmd.count("--immutable-driver") != 1
                or json.loads(cmd[cmd.index("--immutable-driver") + 1]) != scope["driver"]):
            raise ValueError("ISS_DRIVER_REQUEST_MISMATCH")
    root = cmd[cmd.index("--inspection-sysroot") + 1]
    timeout = json.loads(read(request.validation_plan))["timeoutSeconds"]
    return replace(request, **specs(replay / "closed-plan.json", "clang", root, timeout=timeout))


def evaluate_staged(source, directory, clang, sysroot, backend=None):
    """For existing frontend/translation producers. Evaluation owns staging and all layers."""
    from .evaluation import EvaluationRequest, run_evaluation
    from .translation_validation import TargetEnvironment
    source, directory = Path(source).resolve(), Path(directory).resolve()
    report = directory / "translated.json"
    if not approved(report):
        raise ValueError("closed-program.missing-proof")
    env = directory / "target-environment.json"
    save(env, TargetEnvironment("closed-linux", "rv64gc", "lp64d", "x86_64", "sysv_amd64",
                                ("qemu",), ("native",), ("none",), "gnu-linux", "linux-elf").to_dict())
    request = EvaluationRequest(source_root=str(source.parent), source_relative_path=source.name,
                                target_relative_path=source.name, translated_report=str(report),
                                attempt_archive=str(report) + ".attempts.json", target_environment=str(env),
                                translation_artifacts={}, **specs(directory / "validation-plan.json",
                                                                 clang, sysroot, backend))
    result = run_evaluation(request, work_directory=directory / "evaluation")
    save(directory / "evaluation-result.json", result)
    return result


def factory(config):
    from .translation_validation import ValidationLayerResult
    from .validation_status import ValidationStatus as Status
    work = Path(config["work"])
    paths = {side: Path(config[side]) for side in SIDES}
    report = Path(config["report"])

    def validate(*, level, translation_artifact, source_program_artifact, target_program_artifact,
                 validation_plan, **kwargs):
        receipt = {}

        def result(status, data):
            data = {**data, **receipt}
            return ValidationLayerResult(level, status, identity(data), json.dumps(data, sort_keys=True))

        if (level.value != config["level"] or validation_plan.experiment_contract_id != CONTRACT
                or validation_plan.profile.value != "microarch"):
            raise ValueError("closed-program.invalid-plan")
        artifacts = dict(source=source_program_artifact, target=target_program_artifact)
        binaries = {side: work / side / "plain" for side in SIDES}
        try:
            for side, artifact in artifacts.items():
                if (Path(artifact.artifact_path) != binaries[side]
                        or digest(binaries[side]) != artifact.artifact_digest):
                    raise ValueError("closed-program.binary-changed")
            if level.value == "L0":
                scope = fence.checked_scope(paths["source"], paths["target"], report,
                                            config["clang"], config["sysroot"])
                if scope["fragmentId"] != translation_artifact.fragment_id:
                    raise ValueError("closed-program.fragment-mismatch")
                if scope.get("deploymentContract") == DOMAIN:
                    for side in SIDES:
                        if (work / side / "with-driver.c").read_bytes() != combined(paths[side], scope["driver"]):
                            raise ValueError("ISS_DRIVER_SOURCE_CHANGED")
                data = {"context": scope, "sysroot": config["sysroot"], "inputs": {str(p): digest(p) for p in (*paths.values(), report)},
                        "binaryDigests": {s: a.artifact_digest for s, a in artifacts.items()}}
                for side in SIDES:
                    expected = {"input": data["inputs"][str(paths[side])],
                                "report": data["inputs"][str(report)],
                                "binary": data["binaryDigests"][side]}
                    if json.loads(read(work / side / "binding.json")) != expected:
                        raise ValueError("closed-program.build-binding-changed")
                data["requirementIdentity"] = identity({"contract": CONTRACT, "build": data})
                save(work / "closed-build.json", data)
            elif level.value == "L1":
                original = fence.execute(work, "rv64", ["qemu-riscv64", "-L", config["sysroot"], binaries["source"]])
                if original != fence.execute(work, "native", [binaries["target"]]):
                    return result(Status.FAILED, {"reason": "fence.program.output-mismatch"})
                data = {ch: digest(work / ("native." + ch)) for ch in ("stdout", "stderr")}
            elif level.value == "L3":
                prior = kwargs["prior_layer_results"]
                if [r.level.value for r in prior if r.status is Status.VERIFIED] != ["L0", "L1", "L2"]:
                    raise ValueError("closed-program.missing-prior-evidence")
                build = json.loads(prior[0].detail)
                expected = []
                observations = json.loads(prior[1].detail)
                for ch in ("stdout", "stderr"):
                    h = observations[ch]
                    p = work / ("native." + ch)
                    if digest(p) != h:
                        raise ValueError("closed-program.observation-changed")
                    expected.append(p.read_bytes())
                from .closed_program_intent import checked_row, invocation
                payload = json.loads(read(report))
                manifest = kwargs.get("l3_requirement_manifest")
                if manifest is None:
                    # Direct staged replay still uses the same pre-execution classifier.
                    from .l3_intent_requirements import classify_l3_requirements
                    manifest = classify_l3_requirements(payload).to_dict()
                row = checked_row(payload, manifest)
                if (row["fragmentId"] != translation_artifact.fragment_id
                        or row["proofIdentity"] != translation_artifact.proof_identity
                        or build["context"] != payload["findings"][0]["approvalArtifact"]["orderingProofScope"]
                        or build["inputs"][str(report)] != digest(report)):
                    raise ValueError("closed-program.intent-binding")
                receipt = invocation(row, build, [r.evidence_identity for r in prior])
                data = fence.execution_evidence(work, binaries, build["context"], tuple(expected),
                                                config["sysroot"], config["backend"])
                data = dict(data, requirementIdentity=build["requirementIdentity"],
                            priorEvidence=[r.evidence_identity for r in prior])
                if (any(digest(p) != h for p, h in build["inputs"].items())
                        or any(digest(binaries[s]) != a.artifact_digest for s, a in artifacts.items())):
                    raise ValueError("closed-program.artifact-changed")
            else:
                raise ValueError("closed-program.invalid-layer")
            return result(Status.VERIFIED, data)
        except (KeyError, ValueError, OSError, TypeError, subprocess.SubprocessError) as exc:
            if isinstance(exc, fence.TraceOutputMismatch):
                return result(Status.INCONCLUSIVE, {"reason": str(exc), "traceSide": exc.side,
                                                    "outputDifferences": exc.channels})
            failed = str(exc) in {"fence.machine.order-mismatch", "fence.trace.execution-count-mismatch"}
            return result(Status.FAILED if failed else Status.INCONCLUSIVE, {"reason": str(exc)})
    return validate


if __name__ == "__main__":
    if sys.argv[1] == "--evaluate":
        evaluate_staged(*sys.argv[2:])
        sys.exit(0)
    side, path, report, output = sys.argv[1:]
    original_path = path
    binding = {"input": digest(path), "report": digest(report)}
    finding, = json.loads(read(report))["findings"]
    dest = Path(output)
    cc = {"source": "riscv64-linux-gnu-gcc", "target": "gcc"}[side]
    scope = (finding.get("approvalArtifact") or {}).get("orderingProofScope") or {}
    if scope.get("deploymentContract") == DOMAIN:
        dest.parent.mkdir(parents=True, exist_ok=True)
        unit = dest.parent / "with-driver.c"
        unit.write_bytes(combined(path, scope["driver"]))
        path = unit
    binary, _, _ = fence.build(Path(path), side, cc, dest.parent.parent,
                               finding["fragment"]["enclosingFunction"])
    if digest(original_path) != binding["input"] or digest(report) != binding["report"]:
        raise ValueError("closed-program.build-input-changed")
    save(dest.parent / "binding.json", dict(binding, binary=digest(binary)))
    if Path(binary) != dest:
        raise ValueError("closed-program.build-output")
