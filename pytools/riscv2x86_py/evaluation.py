"""End-to-end, replayable evaluation orchestration for translation attempts."""
from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time
from typing import Callable, Mapping, Sequence

from .candidate_materialization import (
    CandidateArtifactManifest, materialize_candidate_tree,
    verify_candidate_artifact_manifest,
)
from .schema import PublicationOutcome, TranslationOutcome
from .translation_attempt import (
    AttemptStagingDisposition, TranslationAttemptArchive,
    load_translation_attempt_archive,
)
from .l2_dimensions import L2ClaimScope, L2DimensionStatus, parse_l2_dimensions
from .l2_results import L2FragmentResult
from . import l2_compiler_interface as interface_l2
from .joint_validation_operation import operation as joint_operation
from .l2_program_results import (
    aggregate_observation_identity,
    ProgramExecutionEvidence, ProgramL2GroupResult, ProgramL2MemberResult,
    sample_set_identity,
)
from .translation_artifact_binding import artifacts_from_report
from .translation_validation import (
    ProgramArtifact, TranslationValidationResult, ValidationPlan,
    ValidationProfile, load_target_environment,
    load_validation_plan, run_translation_validation,
    translation_artifact_from_dict,
)
from .l1_differential import (
    ARCHITECTURAL_COMPARISON_POLICY, L1_COMPARISON_POLICY,
)
from .validation_runtime_registry import validation_runtime_registry_from_dict
from .l2_validator_resolution import (
    provider_from_dict, resolve_fragment_execution_plan,
    write_resolved_execution_plan,
)
from .validation_status import PreservationMode, ValidationStatus


LEGACY_EVALUATION_REQUEST_SCHEMA = "riscv2x86.evaluation-request.v1"
EVALUATION_REQUEST_SCHEMA = "riscv2x86.evaluation-request.v2"
LEGACY_EVALUATION_RESULT_SCHEMA = "riscv2x86.evaluation-result.v1"
EVALUATION_RESULT_SCHEMA = "riscv2x86.evaluation-result.v2"
EVALUATION_REPLAY_SCHEMA = "riscv2x86.evaluation-replay.v1"
TRANSLATION_EVALUATION_LINK_SCHEMA = "riscv2x86.translation-evaluation-link.v4"
_EMITTED = {
    TranslationOutcome.EMITTED, TranslationOutcome.STRENGTHENED,
    TranslationOutcome.FUNCTIONAL_FALLBACK,
}
_NON_CANDIDATE_STATUS = {
    TranslationOutcome.NEEDS_ROUTE: ValidationStatus.NEEDS_ROUTE,
    TranslationOutcome.UNSUPPORTED: ValidationStatus.UNSUPPORTED,
    TranslationOutcome.KEEP: ValidationStatus.KEEP,
}


def _effective_validation_contract(
    requested_plan: ValidationPlan, translation: object,
    requested_comparison_policy: str,
) -> tuple[ValidationPlan, str, str]:
    """Close a pre-translation maximum profile against the typed artifact.

    Automatic inventories are necessarily created before translation chooses a
    strict or functional-only candidate. Their profile is therefore a maximum
    requested level, not authority to escalate the eventual artifact claim.
    Functional fallbacks are evaluated through L0/L1 and, when the requested
    maximum includes L2, through a typed approved-functional-relation L2. They
    retain an explicit reason for the per-attempt contraction. The strict validation entry point
    remains fail-closed if a caller bypasses this orchestration step.
    """
    mode = getattr(translation, "preservation_mode", None)
    if (requested_plan.profile is ValidationProfile.MICROARCH_DIAGNOSTIC and
            mode is PreservationMode.FUNCTIONAL_EQUIVALENCE_ONLY):
        policy = (L1_COMPARISON_POLICY if requested_comparison_policy == ARCHITECTURAL_COMPARISON_POLICY
                  else requested_comparison_policy)
        return requested_plan, policy, "artifact-bounded-l3-diagnostic"
    if (mode is not PreservationMode.FUNCTIONAL_EQUIVALENCE_ONLY
            or requested_plan.profile in {
                ValidationProfile.BUILD, ValidationProfile.FUNCTIONAL,
                ValidationProfile.FUNCTIONAL_RELATION,
            }):
        return requested_plan, requested_comparison_policy, ""
    effective = replace(
        requested_plan,
        plan_id=requested_plan.plan_id + ":effective-functional-relation",
        profile=ValidationProfile.FUNCTIONAL_RELATION,
        experiment_contract_id="",
    )
    policy = (
        L1_COMPARISON_POLICY
        if requested_comparison_policy == ARCHITECTURAL_COMPARISON_POLICY
        else requested_comparison_policy
    )
    return effective, policy, "artifact-approved-functional-relation"


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _digest_bytes(value: bytes) -> str:
    return "sha256:" + sha256(value).hexdigest()


def _digest_file(path: Path) -> str:
    return _digest_bytes(path.read_bytes())


def _safe_relative(value: str, label: str) -> str:
    path = Path(value)
    if not value or path.is_absolute() or ".." in path.parts:
        raise ValueError(label + " must be a safe relative path")
    return path.as_posix()


def _strings(value: object, label: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(label + " must be an array of non-empty strings")
    if not allow_empty and not value:
        raise ValueError(label + " must not be empty")
    return tuple(value)


@dataclass(frozen=True)
class BuildSpec:
    artifact_id: str
    artifact_kind: str
    output_relative_path: str
    command: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.artifact_id or self.artifact_kind not in {"object", "executable", "shared_library"}:
            raise ValueError("evaluation build artifact contract is invalid")
        _safe_relative(self.output_relative_path, "build output")
        if not self.command:
            raise ValueError("evaluation build command is empty")


@dataclass(frozen=True)
class EvaluationRequest:
    source_root: str
    source_relative_path: str
    target_relative_path: str
    translated_report: str
    attempt_archive: str
    validation_plan: str
    target_environment: str
    runtime_registry_template: Mapping[str, object]
    translation_artifacts: Mapping[str, Mapping[str, object]]
    source_build: BuildSpec
    target_build: BuildSpec
    translation_command: tuple[str, ...] = ()
    comparison_policy: str = "riscv2x86.comparison-policy.none.v1"
    validation_unit: str = "program"
    validation_group_id: str = ""
    selected_attempt_ids: tuple[str, ...] = ()
    schema_version: str = EVALUATION_REQUEST_SCHEMA

    def __post_init__(self) -> None:
        if self.schema_version not in {LEGACY_EVALUATION_REQUEST_SCHEMA, EVALUATION_REQUEST_SCHEMA}:
            raise ValueError("evaluation request schema is unsupported")
        for value, label in ((self.source_relative_path, "source path"),
                             (self.target_relative_path, "target path")):
            _safe_relative(value, label)
        if not self.source_root or not self.translated_report or not self.attempt_archive:
            raise ValueError("evaluation source/report/archive identity is incomplete")
        if not self.validation_plan or not self.target_environment or not self.comparison_policy:
            raise ValueError("evaluation validation contract is incomplete")
        if self.validation_unit not in {"program", "single_candidate", "group"}:
            raise ValueError("evaluation validation unit is unsupported")
        if self.selected_attempt_ids != tuple(sorted(set(self.selected_attempt_ids))):
            raise ValueError("evaluation selected attempts must be unique and sorted")
        if self.validation_unit == "program" and self.selected_attempt_ids:
            raise ValueError("program validation cannot select individual attempts")
        if self.validation_unit == "single_candidate" and len(self.selected_attempt_ids) != 1:
            raise ValueError("single-candidate validation requires exactly one attempt")
        if self.validation_unit == "group" and not self.selected_attempt_ids:
            raise ValueError("group validation requires selected attempts")
        if self.validation_unit != "program" and not self.validation_group_id:
            raise ValueError("candidate validation requires a group identity")


def _build_spec(value: object, label: str) -> BuildSpec:
    if not isinstance(value, Mapping) or set(value) != {
        "artifactId", "artifactKind", "outputRelativePath", "command",
    }:
        raise ValueError(label + " build spec fields are invalid")
    for name in ("artifactId", "artifactKind", "outputRelativePath"):
        if not isinstance(value.get(name), str):
            raise ValueError(label + " build spec strings are invalid")
    return BuildSpec(str(value["artifactId"]), str(value["artifactKind"]),
                     str(value["outputRelativePath"]), _strings(value["command"], label + ".command"))


def evaluation_request_from_dict(value: Mapping[str, object]) -> EvaluationRequest:
    fields = {
        "schemaVersion", "sourceRoot", "sourceRelativePath", "targetRelativePath",
        "translatedReport", "attemptArchive", "validationPlan", "targetEnvironment",
        "runtimeRegistryTemplate", "translationArtifacts", "sourceBuild", "targetBuild",
        "translationCommand", "comparisonPolicy",
    }
    grouping_fields = {"validationUnit", "validationGroupId", "selectedAttemptIds"}
    schema_version = value.get("schemaVersion")
    expected = (fields if schema_version == LEGACY_EVALUATION_REQUEST_SCHEMA else fields | grouping_fields)
    if schema_version not in {LEGACY_EVALUATION_REQUEST_SCHEMA, EVALUATION_REQUEST_SCHEMA} or set(value) != expected:
        raise ValueError("evaluation request fields are incomplete or unknown")
    registry, artifacts = value.get("runtimeRegistryTemplate"), value.get("translationArtifacts")
    if not isinstance(registry, Mapping) or not isinstance(artifacts, Mapping):
        raise ValueError("evaluation registry/artifact maps are invalid")
    artifact_map: dict[str, Mapping[str, object]] = {}
    for name, artifact in artifacts.items():
        if not isinstance(name, str) or not name or not isinstance(artifact, Mapping):
            raise ValueError("evaluation translation artifact entry is malformed")
        artifact_map[name] = artifact
    def text(name: str) -> str:
        item = value.get(name)
        if not isinstance(item, str):
            raise ValueError(name + " must be a string")
        return item
    selected = value.get("selectedAttemptIds", [])
    if not isinstance(selected, list) or not all(isinstance(item, str) and item for item in selected):
        raise ValueError("selectedAttemptIds must be an array of non-empty strings")
    return EvaluationRequest(
        text("sourceRoot"), text("sourceRelativePath"), text("targetRelativePath"),
        text("translatedReport"), text("attemptArchive"), text("validationPlan"),
        text("targetEnvironment"), registry, artifact_map,
        _build_spec(value.get("sourceBuild"), "source"),
        _build_spec(value.get("targetBuild"), "target"),
        _strings(value.get("translationCommand"), "translationCommand", allow_empty=True),
        text("comparisonPolicy"),
        str(value.get("validationUnit", "program")),
        str(value.get("validationGroupId", "")), tuple(selected),
        text("schemaVersion"),
    )


def load_evaluation_request(path: str | Path) -> EvaluationRequest:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, Mapping):
        raise ValueError("evaluation request root must be an object")
    return evaluation_request_from_dict(value)


@dataclass(frozen=True)
class CommandRecord:
    phase: str
    command: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    status: ValidationStatus
    timeout_seconds: int | None = None
    elapsed_seconds: float | None = None

    def to_dict(self) -> dict[str, object]:
        return {"phase": self.phase, "command": list(self.command), "returnCode": self.returncode,
                "stdout": self.stdout, "stderr": self.stderr, "timedOut": self.timed_out,
                "status": self.status.value, "timeoutSeconds": self.timeout_seconds,
                "elapsedSeconds": self.elapsed_seconds}


CommandExecutor = Callable[[Sequence[str], Path, int], CommandRecord]


def _execute(command: Sequence[str], cwd: Path, timeout: int, phase: str) -> CommandRecord:
    started = time.monotonic()
    try:
        result = subprocess.run(command, cwd=cwd, text=True, capture_output=True,
                                check=False, timeout=timeout)
        status = ValidationStatus.VERIFIED if result.returncode == 0 else ValidationStatus.FAILED
        return CommandRecord(phase, tuple(command), result.returncode, result.stdout, result.stderr, False, status, timeout, time.monotonic() - started)
    except FileNotFoundError as exc:
        return CommandRecord(phase, tuple(command), 127, "", str(exc), False, ValidationStatus.INCONCLUSIVE, timeout, time.monotonic() - started)
    except subprocess.TimeoutExpired as exc:
        return CommandRecord(phase, tuple(command), 124, str(exc.stdout or ""),
                             str(exc.stderr or ""), True, ValidationStatus.INCONCLUSIVE, timeout, time.monotonic() - started)


def _replace(value: object, variables: Mapping[str, str]) -> object:
    if isinstance(value, str):
        for name, replacement in variables.items():
            value = value.replace("${" + name + "}", replacement)
        unresolved = re.findall(r"\$\{[A-Z0-9_]+\}", value)
        if unresolved:
            raise ValueError("unresolved evaluation placeholder: " + unresolved[0])
        return value
    if isinstance(value, list):
        return [_replace(item, variables) for item in value]
    if isinstance(value, Mapping):
        return {key: _replace(item, variables) for key, item in value.items()}
    return value


def _path(value: str, base: Path) -> Path:
    path = Path(value)
    return path.resolve() if path.is_absolute() else (base / path).resolve()


def _program(spec: BuildSpec, output: Path, record: CommandRecord) -> ProgramArtifact | None:
    if record.status is not ValidationStatus.VERIFIED or not output.is_file():
        return None
    digest = _digest_file(output)
    identity = _digest_bytes(_canonical({"command": list(record.command), "digest": digest}))
    return ProgramArtifact(spec.artifact_id, str(output), spec.artifact_kind, digest, identity)


def _overall(statuses: Sequence[ValidationStatus]) -> ValidationStatus:
    if any(item is ValidationStatus.FAILED for item in statuses):
        return ValidationStatus.FAILED
    if any(item is ValidationStatus.INCONCLUSIVE for item in statuses):
        return ValidationStatus.INCONCLUSIVE
    for status in (ValidationStatus.NEEDS_ROUTE, ValidationStatus.UNSUPPORTED,
                   ValidationStatus.KEEP, ValidationStatus.NOT_VERIFIED):
        if any(item is status for item in statuses):
            return status
    return ValidationStatus.VERIFIED


def _non_candidate_result(attempt: object) -> dict[str, object]:
    outcome = getattr(attempt, "translation_outcome")
    status = _NON_CANDIDATE_STATUS.get(outcome, ValidationStatus.INCONCLUSIVE)
    return _attempt_result(
        attempt, None, status,
        ("evaluation.translation-outcome-" + outcome.value.replace("_", "-"),),
    )


def _translation_terminal_result(attempt: object) -> dict[str, object]:
    """Recover a terminal semantic result from an authenticated attempt.

    A translator command uses a non-zero exit status both for process failures
    and for deliberate fail-closed semantic outcomes.  The attempt archive is
    the typed, content-addressed authority for distinguishing those cases.
    This helper never upgrades a withheld candidate to an evaluable one.
    """
    outcome = getattr(attempt, "translation_outcome")
    archived_reasons = tuple(getattr(attempt, "reason_codes", ()))
    if outcome in _EMITTED:
        publication = getattr(attempt, "publication_outcome")
        reason = (
            "evaluation.translation-publication-withheld"
            if publication is PublicationOutcome.WITHHELD else
            "evaluation.translation-publication-not-admitted"
        )
        reasons = archived_reasons + (reason,)
        return _attempt_result(
            attempt, None, ValidationStatus.INCONCLUSIVE, reasons,
        )
    if outcome is TranslationOutcome.FAILED:
        reasons = archived_reasons + ("evaluation.translation-outcome-failed",)
        return _attempt_result(attempt, None, ValidationStatus.FAILED, reasons)
    if outcome in _NON_CANDIDATE_STATUS:
        status = _NON_CANDIDATE_STATUS[outcome]
        reasons = archived_reasons + (
            "evaluation.translation-outcome-" + outcome.value.replace("_", "-"),
        )
        return _attempt_result(attempt, None, status, reasons)
    reasons = archived_reasons + ("evaluation.translation-outcome-not-terminal",)
    return _attempt_result(attempt, None, ValidationStatus.FAILED, reasons)


def _translation_command_failure_result(
    request: EvaluationRequest, work: Path, commands: Sequence[CommandRecord],
    record: CommandRecord, plan: ValidationPlan, environment: object,
    archive_path: Path,
) -> dict[str, object] | None:
    """Return a fail-closed result, or allow an evaluable archive onward.

    A valid archive may authoritatively report ``needs_route``, ``unsupported``,
    a source/frontend failure, or an emitted-but-withheld candidate even when
    the command exits non-zero. Missing or malformed evidence remains a real
    command failure. An emitted attempt may continue only when it is already
    admitted or is explicitly staged for this external validation pipeline.
    The latter is not publication: final writeback remains guarded by the
    completed-evaluation promotion contract.
    """
    if record.timed_out:
        return _result(
            request, work, commands, (), ValidationStatus.FAILED,
            ("evaluation.translation-command-timeout",), None,
            plan=plan, environment=environment,
        )
    if record.returncode < 0:
        return _result(request, work, commands, (), ValidationStatus.FAILED,
                       ("evaluation.translation-command-crashed",), None,
                       plan=plan, environment=environment)
    preflight_path = Path(str(_path(request.translated_report, work)) + ".preflight.json")
    if preflight_path.exists():
        from .translation_preflight import read_preflight_failure
        try:
            failure = read_preflight_failure(
                _path(request.translated_report, work),
                _path(request.source_root, work) / request.source_relative_path,
                record.command, record.returncode)
        except (OSError, ValueError, TypeError, KeyError) as exc:
            failure = {"failureStage": "preflight_ingress", "artifactPath": str(preflight_path),
                       "exceptionType": type(exc).__name__, "detail": str(exc)}
            return _result(request, work, commands, (), ValidationStatus.FAILED,
                           ("evaluation.translation-preflight-artifact-invalid",), None,
                           plan=plan, environment=environment, preflight_failure=failure)
        return _result(request, work, commands, (), ValidationStatus.FAILED,
                       ("evaluation.translation-preflight-rejected", failure["reasonCode"]), None,
                       plan=plan, environment=environment, preflight_failure=failure)
    if not archive_path.is_file():
        backend_path = Path(str(_path(request.translated_report, work)) + ".backend-failure.json")
        if backend_path.is_file():
            from .translation_backend_failure import read_failure
            try:
                failure = read_failure(_path(request.translated_report, work),
                    _path(request.source_root, work) / request.source_relative_path, record.command, record.returncode)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                failure = {"failureStage": "backend_failure_diagnostic", "detail": str(exc)}
                code = "evaluation.translation-backend-diagnostic-invalid"
            else:
                code = "evaluation.translation-backend-failed"
            return _result(request, work, commands, (), ValidationStatus.FAILED,
                (code, "evaluation.translation-attempt-archive-missing"), None,
                plan=plan, environment=environment, backend_failure=failure)
        return _result(
            request, work, commands, (), ValidationStatus.FAILED,
            ("evaluation.translation-attempt-archive-missing",), None,
            plan=plan, environment=environment,
        )
    try:
        archive = load_translation_attempt_archive(archive_path)
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return _result(
            request, work, commands, (), ValidationStatus.FAILED,
            ("evaluation.translation-attempt-archive-invalid",), None,
            plan=plan, environment=environment,
        )
    attributable = tuple(
        item for item in archive.attempts
        if not request.selected_attempt_ids or item.artifact_id in request.selected_attempt_ids
    )
    if not attributable:
        return _result(
            request, work, commands, (), ValidationStatus.FAILED,
            ("evaluation.translation-attempt-archive-empty",), None,
            plan=plan, environment=environment,
        )
    evaluable = all(
        item.translation_outcome not in _EMITTED
        or item.publication_outcome is PublicationOutcome.ADMITTED
        or item.staging_disposition is
            AttemptStagingDisposition.EXTERNAL_VALIDATION_PENDING
        for item in attributable
    )
    terminal_non_emitted = all(item.translation_outcome not in _EMITTED
                               for item in attributable)
    if evaluable and not terminal_non_emitted:
        # The failed process status remains in the audit log; the authenticated
        # staging disposition controls whether evaluation may proceed. It does
        # not make a publication claim.
        return None
    attempts = tuple(
        _translation_terminal_result(item)
        if item in attributable else _attempt_result(
            item, None, ValidationStatus.INCONCLUSIVE,
            ("evaluation.attempt-not-in-validation-group",),
        )
        for item in archive.attempts
    )
    final = tuple(item for item in attempts if not request.selected_attempt_ids
                  or item["attemptArtifactId"] in request.selected_attempt_ids)
    status = _overall(tuple(ValidationStatus(str(item["status"])) for item in final))
    reasons = tuple(sorted({reason for item in final for reason in item["reasonCodes"]}))
    return _result(
        request, work, commands, attempts, status, reasons, None,
        plan=plan, environment=environment, skip_requirement_linkage=True,
    )


def _tool_version(executable: str) -> str:
    try:
        result = subprocess.run((executable, "--version"), text=True, capture_output=True,
                                check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    text = (result.stdout or result.stderr).splitlines()
    return text[0].strip() if text else "unavailable"


def _environment_provenance(
    request: EvaluationRequest, commands: Sequence[CommandRecord], environment: object | None,
) -> dict[str, object]:
    executables = sorted({item.command[0] for item in commands if item.command})
    cpu_model = "unavailable"
    microcode = "unavailable"
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith(("model name", "hardware")) and ":" in line:
                cpu_model = line.split(":", 1)[1].strip()
            if line.lower().startswith("microcode") and ":" in line:
                microcode = line.split(":", 1)[1].strip()
            if cpu_model != "unavailable" and microcode != "unavailable":
                break
    except OSError:
        pass
    environment_payload = environment.to_dict() if environment is not None else {}
    return {
        "schemaVersion": "riscv2x86.environment-provenance.v1",
        "kernel": platform.release(), "platform": platform.platform(),
        "machine": platform.machine(), "cpuModel": cpu_model, "microcode": microcode,
        "toolVersions": {name: _tool_version(name) for name in executables},
        "runnerVersions": {
            "source": (_tool_version("qemu-riscv64")
                       if environment_payload.get("sourceRunnerCapabilities")
                       and "qemu" in environment_payload["sourceRunnerCapabilities"] else "custom-or-unavailable"),
            "target": platform.platform(),
        },
        "sourceBuildCommand": list(request.source_build.command),
        "targetBuildCommand": list(request.target_build.command),
        "runtimeIdentity": str(environment_payload.get("runtimeIdentity", "unavailable")),
        "loaderIdentity": str(environment_payload.get("loaderIdentity", "unavailable")),
        "containerImageDigest": os.environ.get("CONTAINER_IMAGE_DIGEST", "unavailable"),
    }


def _native_l3_requirements(request, report_path):
    # The same checked captured-project/report ingress owns both requirement
    # dimensions. Native reports are external audited receipts, not staged
    # report sidecars. Ordinary staged evaluation keeps its original checks.
    template = getattr(request, 'runtime_registry_template', {})
    if not isinstance(template, Mapping) or 'L3' not in template.get('validators', {}):
        return None
    validators = template['validators']
    native_interface = interface_l2.enabled(request) and all(
        validators.get(level, {}).get('type') == 'original-captured-project'
        for level in ('L0', 'L1'))
    if not native_interface and _native_l2_requirements(request, report_path) is None:
        return None
    from .l3_intent_requirements import classify_l3_requirements
    return classify_l3_requirements(json.loads(report_path.read_text(encoding='utf-8'))).to_dict()


def _native_l2_requirements(request, report_path):
    """Only independently audited native reports use explicit native manifests.

    All other routes retain their original automatic-command staging checks.
    No request flag can authorize bypassing staging for an arbitrary report.
    """
    registry = getattr(request, 'runtime_registry_template', {})
    if not isinstance(registry, Mapping):
        raise ValueError('PROJECT_REQUIREMENTS_REGISTRY_INVALID')
    validators = registry.get('validators', {})
    descriptor = validators.get('L2', {})
    if descriptor.get('type') != 'requirement-driven': return None
    owners = [validators.get(level, {}) for level in ('L0', 'L1')]
    if any(owner.get('type') != 'original-captured-project' for owner in owners): return None
    paths = {owner['config']['specPath'] for owner in owners}
    if len(paths) != 1:
        raise ValueError('PROJECT_REQUIREMENTS_OWNER_AMBIGUOUS')
    if _digest_file(Path(descriptor['config']['semanticProfilePath'])) != _digest_file(Path(report_path)):
        raise ValueError('PROJECT_REQUIREMENTS_PROFILE_REPORT_MISMATCH')
    if Path(descriptor['config']['semanticProfilePath']).resolve() != Path(report_path).resolve():
        raise ValueError('PROJECT_REQUIREMENTS_PROFILE_REPORT_MISMATCH')
    from .native_project_l2 import checked_requirements
    return checked_requirements(next(iter(paths)), report_path,
                                descriptor['config']['requirementManifestPath'])


def _materialize_l2_resolution_plans(
    request: EvaluationRequest, report_path: Path,
    archive: TranslationAttemptArchive, replay_directory: Path,
) -> None:
    """Plan every translated fragment before build/runtime availability is known."""
    validators = request.runtime_registry_template.get("validators")
    if not isinstance(validators, Mapping):
        return
    descriptor = validators.get("L2")
    if not isinstance(descriptor, Mapping) or descriptor.get("type") != "requirement-driven":
        return
    config = descriptor.get("config")
    if not isinstance(config, Mapping):
        raise ValueError("requirement-driven L2 registry config is malformed")
    raw_providers = config.get("providers")
    execution_profile = config.get("executionProfile")
    available_capabilities = config.get("environmentCapabilities")
    environment_profiles = config.get("environmentExecutionProfiles")
    if (not isinstance(raw_providers, list) or not isinstance(execution_profile, str)
            or not execution_profile or not isinstance(available_capabilities, list)
            or not isinstance(environment_profiles, list)):
        raise ValueError("requirement-driven L2 provider catalogue/profile is invalid")
    providers = tuple(provider_from_dict(item) for item in raw_providers
                      if isinstance(item, Mapping))
    if len(providers) != len(raw_providers):
        raise ValueError("requirement-driven L2 provider is malformed")
    from .l2_eligibility import load_l2_requirement_manifest
    manifest_path = report_path.with_name(report_path.name + ".l2-requirements.json")
    from .requirement_staging import read_staged_requirements
    manifest = _native_l2_requirements(request, report_path)
    if manifest is None: manifest = read_staged_requirements(report_path)["l2"]
    from .l2_semantic_profile import profile_from_finding
    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = report.get("findings") if isinstance(report, Mapping) else None
    if not isinstance(findings, list):
        raise ValueError("translated report findings are malformed")
    profiles = {}
    for finding in findings:
        if not isinstance(finding, Mapping):
            raise ValueError("translated report finding is malformed")
        profile = profile_from_finding(finding)
        if profile.fragment_id in profiles:
            raise ValueError("translated report contains duplicate fragment profiles")
        profiles[profile.fragment_id] = profile
    for attempt in archive.attempts:
        if attempt.translation_outcome not in _EMITTED:
            continue
        profile = profiles.get(attempt.fragment_id)
        if profile is None:
            raise ValueError("L2 semantic profile is missing for translation attempt fragment")
        plan = resolve_fragment_execution_plan(
            manifest, providers, attempt.fragment_id,
            execution_profile=execution_profile, profile=profile,
            available_capabilities=available_capabilities,
            environment_execution_profiles=environment_profiles,
        )
        if plan is None:
            raise ValueError("L2 requirement is missing for translation attempt fragment")
        path = replay_directory / (
            attempt.artifact_id.replace(":", "-") + "-l2-resolved-plan.json"
        )
        write_resolved_execution_plan(path, plan)


from .atomic_validation_operation import operation as atomic_operation

@atomic_operation('evaluation')
@joint_operation('evaluation')
def run_evaluation(
    request: EvaluationRequest, *, work_directory: str | Path,
    command_executor: Callable[[Sequence[str], Path, int, str], CommandRecord] = _execute,
) -> dict[str, object]:
    """Translate, materialize, build and validate while retaining every outcome."""
    work = Path(work_directory).resolve()
    source_root = Path(request.source_root).resolve()
    if work.exists():
        raise ValueError("evaluation work directory already exists; refusing to overwrite")
    if not source_root.is_dir():
        raise ValueError("evaluation source root is unavailable")
    if work == source_root or source_root in work.parents or work in source_root.parents:
        raise ValueError("evaluation work directory and source root must not overlap")
    work.mkdir(parents=True)
    replay = work / "replay"
    replay.mkdir()
    plan = load_validation_plan(request.validation_plan)
    environment = load_target_environment(request.target_environment)
    report = _path(request.translated_report, work)
    archive_path = _path(request.attempt_archive, work)
    variables = {"SOURCE_ROOT": str(source_root), "WORK_DIR": str(work),
                 "REPLAY_DIR": str(replay),
                 "TRANSLATED_REPORT": str(report),
                 "ATTEMPT_ARCHIVE": str(archive_path)}
    commands: list[CommandRecord] = []
    if request.translation_command:
        preflight_path = Path(str(report) + ".preflight.json")
        if preflight_path.exists():
            return _result(request, work, commands, (), ValidationStatus.FAILED,
                ("evaluation.translation-preflight-artifact-stale",), None,
                plan=plan, environment=environment,
                preflight_failure={"failureStage": "preflight_freshness",
                    "artifactPath": str(preflight_path), "exceptionType": "FileExistsError",
                    "detail": "Preflight artifact predates command invocation; use a fresh work directory"})
        command = tuple(str(item) for item in _replace(list(request.translation_command), variables))
        from .l3_intent_ingress import translation_timeout
        translation_budget = translation_timeout(command, source_root / request.source_relative_path, plan.timeout_seconds)
        record = command_executor(command, work, translation_budget, "translation")
        commands.append(record)
        if (record.status is not ValidationStatus.VERIFIED
                or Path(str(report) + ".preflight.json").exists()
                or not archive_path.is_file()):
            terminal = _translation_command_failure_result(
                request, work, commands, record, plan, environment, archive_path,
            )
            if terminal is not None:
                return terminal

    archive = load_translation_attempt_archive(archive_path)
    attributable = tuple(item for item in archive.attempts
                         if not request.selected_attempt_ids
                         or item.artifact_id in request.selected_attempt_ids)
    if attributable and all(item.translation_outcome not in _EMITTED for item in attributable):
        terminal = tuple(_translation_terminal_result(item) for item in attributable)
        for item in terminal:
            item["reasonCodes"] = [reason for reason in item["reasonCodes"]
                                   if not reason.startswith("publication.")]
        return _result(request, work, commands, terminal,
                       _overall(tuple(ValidationStatus(str(item["status"])) for item in terminal)),
                       tuple(sorted({reason for item in terminal for reason in item["reasonCodes"]})),
                       None, plan=plan, environment=environment, skip_requirement_linkage=True)
    if "--closed-program" in request.translation_command:
        from .closed_program import resolve_request
        request = resolve_request(request, report, replay)
        plan = load_validation_plan(request.validation_plan)
    request = interface_l2.resolve_automatic(request, report)
    from .requirement_staging import RequirementArtifactError
    try:
        _materialize_l2_resolution_plans(request, report, archive, replay)
    except RequirementArtifactError as exc:
        detail = dict(exc.detail)
        detail["translationOutcome"] = detail["translationOutcome"] or "emitted"
        if not detail["publicationOutcome"]:
            detail["publicationOutcome"] = (
                "withheld_pending_validation" if any(item.staging_disposition is
                    AttemptStagingDisposition.EXTERNAL_VALIDATION_PENDING
                    for item in attributable) else "withheld_validation_rejected")
        return _result(request, work, commands, (), ValidationStatus.INCONCLUSIVE,
                       (exc.reason_code,), None, plan=plan, environment=environment,
                       requirement_failure=detail)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        detail = RequirementArtifactError("l2", report, exc).detail
        return _result(request, work, commands, (), ValidationStatus.INCONCLUSIVE,
                       ("evaluation.l2-requirement-classification-failed",), None,
                       plan=plan, environment=environment, requirement_failure=detail)
    staging = work / "candidate-staging"
    candidate_manifest_path = work / "candidate-artifact-manifest.json"
    candidate_manifest = materialize_candidate_tree(
        source_root=source_root, staging_root=staging, translated_report=report,
        attempt_archive=archive_path, manifest_output=candidate_manifest_path,
        selected_attempt_ids=(request.selected_attempt_ids or None),
    )
    verify_candidate_artifact_manifest(
        candidate_manifest, source_root=source_root, staging_root=staging,
        translated_report=report, attempt_archive=archive_path,
    )
    source_path = source_root / request.source_relative_path
    target_path = staging / request.target_relative_path
    if not source_path.is_file() or not target_path.is_file():
        raise ValueError("evaluation source or materialized target source is missing")
    variables.update({
        "SOURCE_PATH": str(source_path), "TARGET_PATH": str(target_path),
        "SOURCE_DIGEST": _digest_file(source_path), "TARGET_DIGEST": _digest_file(target_path),
        "CANDIDATE_MANIFEST": str(candidate_manifest_path),
        "CANDIDATE_MANIFEST_ID": candidate_manifest.manifest_id,
    })
    attributable_archive = tuple(
        item for item in archive.attempts
        if not request.selected_attempt_ids or item.artifact_id in request.selected_attempt_ids
    )
    emitted_archive = tuple(
        item for item in attributable_archive if item.translation_outcome in _EMITTED
    )
    unresolved_program_members = tuple(
        item for item in archive.attempts
        if item.translation_outcome not in _EMITTED | {TranslationOutcome.KEEP}
    ) if request.validation_unit == 'program' else ()
    programs = []
    build_specs = [("source-build", request.source_build)]
    if emitted_archive and not unresolved_program_members:
        build_specs.append(("target-build", request.target_build))
    for phase, spec in build_specs:
        output = work / _safe_relative(spec.output_relative_path, phase + " output")
        output.parent.mkdir(parents=True, exist_ok=True)
        local = dict(variables); local["OUTPUT"] = str(output)
        command = tuple(str(item) for item in _replace(list(spec.command), local))
        record = command_executor(command, work, plan.timeout_seconds, phase)
        if record.status is ValidationStatus.VERIFIED and not output.is_file():
            record = CommandRecord(phase, command, record.returncode, record.stdout,
                                   record.stderr + "\nbuild output is missing", False, ValidationStatus.FAILED)
        commands.append(record)
        programs.append(_program(spec, output, record))
        variables[("SOURCE" if phase == "source-build" else "TARGET") + "_ARTIFACT_PATH"] = str(output)
        if programs[-1] is not None:
            variables[("SOURCE" if phase == "source-build" else "TARGET") + "_ARTIFACT_DIGEST"] = programs[-1].artifact_digest
    source_record = next(item for item in commands if item.phase == "source-build")
    target_record = next((item for item in commands if item.phase == "target-build"), None)
    if emitted_archive and unresolved_program_members:
        # A partial tree is retained for diagnosis, never passed to the target
        # compiler as a complete cross-ISA program. Preserve upstream outcomes.
        reason = 'evaluation.program-translation-incomplete'
        attempts = tuple(
            _attempt_result(item, None, ValidationStatus.INCONCLUSIVE, (reason,))
            if item.translation_outcome in _EMITTED else _non_candidate_result(item)
            for item in archive.attempts)
        reasons = {reason}
        if source_record.status is not ValidationStatus.VERIFIED:
            reasons.add('evaluation.source-build-not-verified')
        return _result(request, work, commands, attempts, ValidationStatus.INCONCLUSIVE,
                       tuple(sorted(reasons)), candidate_manifest, plan=plan,
                       environment=environment, source_program=programs[0], target_program=None)
    if not emitted_archive:
        per_attempt = tuple(
            _non_candidate_result(item)
            if item in attributable_archive else _attempt_result(
                item, None, ValidationStatus.INCONCLUSIVE,
                ("evaluation.attempt-not-in-validation-group",),
            )
            for item in archive.attempts
        )
        attributable = [item for item in per_attempt if not request.selected_attempt_ids
                        or item["attemptArtifactId"] in request.selected_attempt_ids]
        status = _overall(tuple(ValidationStatus(item["status"]) for item in attributable))
        reasons = tuple(sorted({reason for item in attributable for reason in item["reasonCodes"]}))
        if source_record.status is not ValidationStatus.VERIFIED:
            status = source_record.status
            reasons = tuple(sorted(set(reasons) | {"evaluation.source-build-not-verified"}))
        return _result(
            request, work, commands, per_attempt, status, reasons, candidate_manifest,
            plan=plan, environment=environment,
            source_program=programs[0] if programs else None, target_program=None,
        )
    missing_artifact_ids = {
        item.finding_id for item in archive.attempts
        if item.translation_outcome in _EMITTED
        and item.finding_id not in request.translation_artifacts
    }
    derived_artifacts = artifacts_from_report(
        report, archive, finding_ids=missing_artifact_ids,
    ) if missing_artifact_ids else {}
    build_status = _overall(tuple(item.status for item in commands if item.phase.endswith("build")))
    if build_status is not ValidationStatus.VERIFIED:
        if source_record.status is not ValidationStatus.VERIFIED:
            reason = "evaluation.source-build-not-verified"
            failing_status = source_record.status
        else:
            assert target_record is not None
            reason = ("evaluation.target-build-failed"
                      if target_record.status is ValidationStatus.FAILED
                      else "evaluation.target-build-inconclusive")
            failing_status = target_record.status
        attempts = tuple(
            _attempt_result(item, None, failing_status, (reason,))
            if item.translation_outcome in _EMITTED else _non_candidate_result(item)
            for item in archive.attempts
        )
        return _result(request, work, commands, attempts, build_status,
                       (reason,), candidate_manifest, plan=plan, environment=environment,
                       source_program=programs[0] if programs else None,
                       target_program=programs[1] if len(programs) > 1 else None)
    source_program, target_program = programs
    assert source_program is not None and target_program is not None
    from .l3_scoped_policy import POLICY as L3_SCOPED_POLICY, select as select_l3
    l3_descriptor = request.runtime_registry_template.get("validators", {}).get("L3", {})
    scoped_l3 = l3_descriptor.get("config", {}).get("scopePolicy") == L3_SCOPED_POLICY
    l3_project_manifest = _native_l3_requirements(request, report) if scoped_l3 else None
    if scoped_l3 and l3_project_manifest is None and report.with_name(report.name + ".l3-requirements.json").is_file():
        from .requirement_staging import read_staged_requirements
        l3_project_manifest = read_staged_requirements(report)["l3"]
    l3_decisions = {row["findingId"]: select_l3(row)
                    for row in (l3_project_manifest or {}).get("requirements", [])}
    per_attempt = []
    for attempt in archive.attempts:
        if (request.selected_attempt_ids
                and attempt.artifact_id not in request.selected_attempt_ids):
            per_attempt.append(_attempt_result(
                attempt, None, ValidationStatus.INCONCLUSIVE,
                ("evaluation.attempt-not-in-validation-group",),
            ))
            continue
        if attempt.translation_outcome not in _EMITTED:
            per_attempt.append(_non_candidate_result(attempt))
            continue
        raw_artifact = request.translation_artifacts.get(attempt.finding_id)
        if raw_artifact is None and attempt.finding_id not in derived_artifacts:
            per_attempt.append(_attempt_result(
                attempt, None, ValidationStatus.INCONCLUSIVE,
                ("evaluation.translation-artifact-missing",),
            ))
            continue
        translation = (derived_artifacts[attempt.finding_id]
                       if raw_artifact is None
                       else translation_artifact_from_dict(raw_artifact))
        if translation.fragment_id != attempt.fragment_id:
            per_attempt.append(_attempt_result(
                attempt, None, ValidationStatus.FAILED,
                ("evaluation.translation-artifact-fragment-mismatch",),
            ))
            continue
        attempt_variables = dict(variables)
        attempt_variables.update({"ATTEMPT_ID": attempt.artifact_id,
                                  "FRAGMENT_ID": attempt.fragment_id,
                                  "FINDING_ID": attempt.finding_id,
                                  "TRANSLATION_ID": translation.identity})
        registry_replay = replay / (attempt.artifact_id.replace(":", "-") + "-registry.json")
        try:
            registry_payload = _replace(request.runtime_registry_template, attempt_variables)
            if not isinstance(registry_payload, Mapping):
                raise ValueError("resolved runtime registry is malformed")
            registry_replay.write_text(json.dumps(registry_payload, indent=2, sort_keys=True) + "\n")
            registry = validation_runtime_registry_from_dict(registry_payload)
            effective_plan, effective_policy, profile_reason = \
                _effective_validation_contract(
                    plan, translation, request.comparison_policy,
                )
            l3_decision = l3_decisions.get(attempt.finding_id)
            if scoped_l3 and l3_decision is None:
                raise ValueError("l3.scope.finding-decision-missing")
            if scoped_l3 and plan.profile is ValidationProfile.MICROARCH:
                if l3_decision["status"] in {"not_applicable", "outside_scope"}:
                    effective_plan = replace(effective_plan, experiment_contract_id="",
                                             profile=(ValidationProfile.ARCHITECTURAL
                                                      if effective_plan.profile is ValidationProfile.MICROARCH
                                                      else effective_plan.profile))
                    profile_reason = "l3.scope." + l3_decision["status"]
                elif effective_plan.profile is ValidationProfile.FUNCTIONAL_RELATION:
                    effective_plan = replace(plan, profile=ValidationProfile.MICROARCH_DIAGNOSTIC)
                    profile_reason = "l3.scope.functional-candidate-bounded-experiment"
            l3_manifest = None
            l3_profile = None
            l3_intent_issue = ""
            if effective_plan.profile in {ValidationProfile.MICROARCH, ValidationProfile.MICROARCH_DIAGNOSTIC}:
                from .l3_intent_requirements import parse_l3_requirement_manifest
                sidecar = report.with_name(report.name + ".l3-requirements.json")
                l3_manifest = (l3_project_manifest if scoped_l3
                               else _native_l3_requirements(request, report))
                if l3_manifest is None and sidecar.is_file():
                    l3_manifest = parse_l3_requirement_manifest(
                        json.loads(sidecar.read_text(encoding="utf-8"))
                    ).to_dict()
                translated = json.loads(report.read_text(encoding="utf-8"))
                findings = translated.get("findings") if isinstance(translated, Mapping) else None
                if isinstance(findings, list):
                    matches = [item.get("l3IntentProfile") for item in findings
                               if isinstance(item, Mapping) and isinstance(item.get("fragment"), Mapping)
                               and item["fragment"].get("id") == attempt.fragment_id]
                    if len(matches) == 1 and isinstance(matches[0], Mapping):
                        l3_profile = matches[0]
                        from .l3_intent_ingress import validate_receipt
                        finding = next(item for item in findings if isinstance(item, Mapping)
                                       and isinstance(item.get("fragment"), Mapping)
                                       and item["fragment"].get("id") == attempt.fragment_id)
                        try:
                            receipt_profile = validate_receipt(finding, translation, source_path, report)
                            if (l3_descriptor.get("type") == "l3-mechanism-route" and
                                    l3_descriptor.get("config",{}).get("routeConfig",{}).get("localObservation") is True and
                                    effective_plan.profile is ValidationProfile.MICROARCH and
                                    receipt_profile.intent_kind.value == "none" and
                                    not receipt_profile.required_properties and l3_manifest):
                                from .l3_discovery import POLICY as discovery_policy
                                row, = [r for r in l3_manifest["requirements"]
                                        if r["findingId"] == attempt.finding_id]
                                if (l3_profile.get("sourceIntent") == discovery_policy and
                                        row["profileIdentity"] == receipt_profile.profile_identity and
                                        row["eligibilityStatus"] == "not_applicable" and
                                        not row["requiredProperties"]):
                                    effective_plan = replace(effective_plan, experiment_contract_id="",
                                                             profile=ValidationProfile.ARCHITECTURAL)
                                    profile_reason = "l3.discovery.not_applicable"
                        except (OSError, ValueError, KeyError, TypeError) as exc:
                            if not scoped_l3:
                                raise
                            l3_intent_issue = str(exc)

            from .l3_execution_context import L3ExecutionContext
            l3_context = (L3ExecutionContext.create(source_program, target_program)
                          if effective_plan.profile in {ValidationProfile.MICROARCH,
                                                       ValidationProfile.MICROARCH_DIAGNOSTIC} else None)
            validation = run_translation_validation(
                translation, source_program, target_program, effective_plan,
                environment, registry, comparison_policy=effective_policy,
                l3_execution_context=l3_context,
                l3_requirement_manifest=l3_manifest,
                l3_intent_profile=l3_profile,
                l3_attempt_binding=(attempt.artifact_id, candidate_manifest.manifest_id)
                    if scoped_l3 or interface_l2.enabled(request) else None,
                l3_intent_issue=l3_intent_issue,
                l3_plan_directory=str(replay) if effective_plan.profile in {
                    ValidationProfile.MICROARCH, ValidationProfile.MICROARCH_DIAGNOSTIC} else None,
            )
            attempt_result = _attempt_result(attempt, validation, validation.status,
                                               validation.reason_codes,
                                               (str(registry_replay.relative_to(work)),),
                                               translation,
                                               requested_profile=plan.profile.value,
                                               effective_profile=effective_plan.profile.value,
                                               profile_selection_reason=profile_reason,
                                               requested_comparison_policy=request.comparison_policy,
                                               effective_comparison_policy=effective_policy)
            if scoped_l3:
                attempt_result["l3ScopeDecision"] = l3_decision
            per_attempt.append(attempt_result)
        except Exception as exc:
            failure = replay / (attempt.artifact_id.replace(":", "-") + "-failure.json")
            failure.write_text(json.dumps({
                "schemaVersion": EVALUATION_REPLAY_SCHEMA,
                "attemptArtifactId": attempt.artifact_id,
                "errorType": type(exc).__name__, "detail": str(exc),
            }, indent=2, sort_keys=True) + "\n")
            per_attempt.append(_attempt_result(
                attempt, None, ValidationStatus.INCONCLUSIVE,
                ("evaluation.attempt-validation-error",),
                (str(failure.relative_to(work)),),
                diagnostic={
                    "schemaVersion": "riscv2x86.evaluation-diagnostic.v1",
                    "stage": "attempt_validation",
                    "errorType": type(exc).__name__,
                    "detail": str(exc),
                    "artifactPath": str(failure.relative_to(work)),
                },
            ))
    attributable = [item for item in per_attempt if not request.selected_attempt_ids
                    or item["attemptArtifactId"] in request.selected_attempt_ids]
    overall = _overall(tuple(ValidationStatus(item["status"]) for item in attributable))
    reasons = tuple(sorted(set(reason for item in attributable for reason in item["reasonCodes"])))
    return _result(
        request, work, commands, tuple(per_attempt), overall, reasons, candidate_manifest,
        plan=plan, environment=environment,
        source_program=source_program, target_program=target_program,
    )


def _attempt_result(attempt: object, validation: TranslationValidationResult | None,
                    status: ValidationStatus, reasons: Sequence[str],
                    replay_artifacts: Sequence[str] = (),
                    translation: object | None = None, *,
                    requested_profile: str = "", effective_profile: str = "",
                    profile_selection_reason: str = "",
                    requested_comparison_policy: str = "",
                    effective_comparison_policy: str = "",
                    diagnostic: Mapping[str, object] | None = None) -> dict[str, object]:
    return {
        "findingId": getattr(attempt, "finding_id"),
        "fragmentId": getattr(attempt, "fragment_id"),
        "attemptArtifactId": getattr(attempt, "artifact_id"),
        "routeAuthorityDiagnostics": [dict(x) for x in getattr(attempt, "route_authority_diagnostics", ())],
        "translationOutcome": getattr(attempt, "translation_outcome").value,
        "status": status.value,
        "validation": None if validation is None else validation.to_dict(),
        "requestedValidationProfile": requested_profile,
        "effectiveValidationProfile": effective_profile,
        "profileSelectionReason": profile_selection_reason,
        "requestedComparisonPolicy": requested_comparison_policy,
        "effectiveComparisonPolicy": effective_comparison_policy,
        "translationArtifact": None if translation is None else {
            "fragment_id": translation.fragment_id,
            "source_model_identity": translation.source_model_identity,
            "translation_plan_id": translation.translation_plan_id,
            "constraint_id": translation.constraint_id,
            "proof_identity": translation.proof_identity,
            "preservation_mode": translation.preservation_mode.value,
            "shell_facts_identity": translation.shell_facts_identity,
            "runtime_contract_id": translation.runtime_contract_id,
            "runtime_contract_version": translation.runtime_contract_version,
            "recipe_id": translation.recipe_id,
            "ignored_source_state": list(translation.ignored_source_state),
            "semantic_class": translation.semantic_class,
            "target_route": translation.target_route,
            "l2_authority_identity": translation.l2_authority_identity,
            "effect_relation_set_identity": translation.effect_relation_set_identity,
            "l2_authority_complete": translation.l2_authority_complete,
            "l2_semantic_profile_identity": translation.l2_semantic_profile_identity,
            "l2_pattern_kind": translation.l2_pattern_kind,
            "renderer_semantic_contract_id": translation.renderer_semantic_contract_id,
        },
        "reasonCodes": list(sorted(set(reasons))),
        "replayArtifacts": list(replay_artifacts),
        "diagnostic": None if diagnostic is None else dict(diagnostic),
    }


def _request_identity(request: EvaluationRequest) -> str:
    payload = {
        "schemaVersion": request.schema_version, "sourceRoot": request.source_root,
        "sourceRelativePath": request.source_relative_path,
        "targetRelativePath": request.target_relative_path,
        "translatedReport": request.translated_report, "attemptArchive": request.attempt_archive,
        "validationPlan": request.validation_plan, "targetEnvironment": request.target_environment,
        "runtimeRegistryTemplate": request.runtime_registry_template,
        "translationArtifacts": request.translation_artifacts,
        "sourceBuild": request.source_build.__dict__, "targetBuild": request.target_build.__dict__,
        "translationCommand": list(request.translation_command),
        "comparisonPolicy": request.comparison_policy,
        "validationUnit": request.validation_unit,
        "validationGroupId": request.validation_group_id,
        "selectedAttemptIds": list(request.selected_attempt_ids),
    }
    return _digest_bytes(_canonical(payload))


def _result(request: EvaluationRequest, work: Path, commands: Sequence[CommandRecord],
            attempts: Sequence[Mapping[str, object]], status: ValidationStatus,
            reasons: Sequence[str], manifest: CandidateArtifactManifest | None, *,
            plan: object | None = None, environment: object | None = None,
            source_program: ProgramArtifact | None = None,
            target_program: ProgramArtifact | None = None,
            requirement_failure: Mapping[str, object] | None = None,
            skip_requirement_linkage: bool = False,
            preflight_failure: Mapping[str, object] | None = None,
            backend_failure: Mapping[str, object] | None = None) -> dict[str, object]:
    def program(value: ProgramArtifact | None) -> object:
        return None if value is None else {
            "artifact_id": value.artifact_id, "artifact_path": value.artifact_path,
            "artifact_kind": value.artifact_kind, "artifact_digest": value.artifact_digest,
            "build_identity": value.build_identity,
        }
    try:
        linkage = ({"schemaVersion": "riscv2x86.translation-backend-evaluation-link.v1",
                    "backendFailure": dict(backend_failure)} if backend_failure is not None else
                   {"schemaVersion": "riscv2x86.translation-preflight-evaluation-link.v1",
                    "preflightFailure": dict(preflight_failure)} if preflight_failure is not None
                   else {} if requirement_failure is not None or skip_requirement_linkage
                   else _translation_evaluation_linkage(request, work, attempts))
    except Exception as exc:
        from .requirement_staging import RequirementArtifactError
        if not isinstance(exc, RequirementArtifactError):
            raise
        requirement_failure = exc.detail
        status = ValidationStatus.INCONCLUSIVE
        reasons = tuple(sorted(set(reasons) | {exc.reason_code}))
        linkage = {}
    payload: dict[str, object] = {
        "schemaVersion": EVALUATION_RESULT_SCHEMA,
        "requestIdentity": _request_identity(request), "status": status.value,
        "reasonCodes": list(sorted(set(reasons))),
        "candidateManifestId": "" if manifest is None else manifest.manifest_id,
        "attempts": list(attempts), "commands": [item.to_dict() for item in commands],
        "replayArtifact": "replay/evaluation-replay.json",
        "validationPlan": None if plan is None else {
            "schemaVersion": plan.schema_version, "planId": plan.plan_id,
            "profile": plan.profile.value, "sourceRunner": plan.source_runner,
            "targetRunner": plan.target_runner, "seed": plan.seed,
            "timeoutSeconds": plan.timeout_seconds,
            "runtimeRegistryVersion": plan.runtime_registry_version,
            "experimentContractId": plan.experiment_contract_id,
        },
        "targetEnvironment": None if environment is None else environment.to_dict(),
        "sourceProgramArtifact": program(source_program),
        "targetProgramArtifact": program(target_program),
        "comparisonPolicy": request.comparison_policy,
        "validationUnit": request.validation_unit,
        "validationGroupId": request.validation_group_id,
        "selectedAttemptIds": list(request.selected_attempt_ids),
        "environmentProvenance": _environment_provenance(request, commands, environment),
        "translationEvaluationLink": linkage,
    }
    if '--project-build-contract' in request.translation_command:
        try:
            from .project_build_contract import load as load_project
            command=list(request.translation_command)
            if command.count('--project-build-contract')!=1:raise ValueError('PROJECT_CONTRACT_ARGUMENT_AMBIGUOUS')
            contract_path=command[command.index('--project-build-contract')+1]
            contract=load_project(contract_path)
            binding={'schemaVersion':'riscv2x86.project-evaluation-binding.v1',
                'contractPath':str(Path(contract_path).resolve()),'contractIdentity':contract['contractIdentity'],
                'translatedReportPath':str(_path(request.translated_report,work)),
                'sourceProgramArtifact':payload['sourceProgramArtifact'],
                'targetProgramArtifact':payload['targetProgramArtifact']}
            binding['bindingIdentity']=_digest_bytes(_canonical(binding))
            payload['projectBuildBinding']=binding
        except (OSError,ValueError,KeyError,IndexError) as exc:
            payload['projectBuildBindingFailure']=str(exc)
            payload['status']=ValidationStatus.INCONCLUSIVE.value
            payload['reasonCodes']=sorted(set(payload['reasonCodes'])|{'evaluation.project-build-binding-invalid'})
    if requirement_failure is not None:
        payload["requirementStagingFailure"] = dict(requirement_failure)
    identity_payload = dict(payload); identity_payload.pop("replayArtifact")
    payload["evaluationIdentity"] = _digest_bytes(_canonical(identity_payload))
    replay_payload = {
        "schemaVersion": EVALUATION_REPLAY_SCHEMA,
        "requestIdentity": payload["requestIdentity"],
        "evaluationIdentity": payload["evaluationIdentity"],
        "commands": payload["commands"], "attempts": payload["attempts"],
        "candidateManifestId": payload["candidateManifestId"],
    }
    replay = work / "replay"
    replay.mkdir(exist_ok=True)
    (replay / "evaluation-replay.json").write_text(
        json.dumps(replay_payload, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    return payload


def _translation_evaluation_linkage(
    request: EvaluationRequest, work: Path, attempts: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    """Bind immutable translation-stage facts to final evaluation outcomes.

    The translated report remains historical evidence.  This joined view is
    the authoritative place to read the later L0-L3 result and avoids
    rewriting a translation-stage ``verificationDetail`` after the fact.
    """
    report_path = _path(request.translated_report, work)
    archive_path = _path(request.attempt_archive, work)
    l2_path = report_path.with_name(report_path.name + ".l2-requirements.json")
    static_l2 = interface_l2.enabled(request)
    l2_requirements = (
        interface_l2.requirements(json.loads(report_path.read_bytes()))
        if static_l2 and report_path.is_file() else _native_l2_requirements(request, report_path)
    )
    if l2_requirements is None and l2_path.is_file() and not static_l2:
        from .requirement_staging import read_staged_requirements
        l2_requirements = read_staged_requirements(report_path)["l2"]
    l3_path = report_path.with_name(report_path.name + ".l3-requirements.json")
    l3_requirements: object = _native_l3_requirements(request, report_path)
    if l3_requirements is None and l3_path.is_file():
        from .requirement_staging import read_staged_requirements
        l3_requirements = read_staged_requirements(report_path)["l3"]
    requirement_by_finding = {
        str(item.get("findingId")): item
        for item in (l2_requirements.get("requirements", [])
                     if isinstance(l2_requirements, Mapping) else [])
        if isinstance(item, Mapping) and isinstance(item.get("findingId"), str)
    }
    has_l2_requirement_manifest = isinstance(l2_requirements, Mapping)
    final_by_finding = {
        str(item.get("findingId")): item for item in attempts
        if isinstance(item.get("findingId"), str)
    }
    emitted_attempt_ids = sorted(
        str(item.get("attemptArtifactId")) for item in attempts
        if item.get("translationOutcome") in {
            "emitted", "strengthened", "functional_fallback"
        } and isinstance(item.get("attemptArtifactId"), str)
    )
    group_payload = {
        "schemaVersion": "riscv2x86.program-validation-group.v3",
        "sourceRelativePath": request.source_relative_path,
        "memberAttemptIds": emitted_attempt_ids,
    }
    validation_group_id = (
        _digest_bytes(_canonical(group_payload)) if emitted_attempt_ids else ""
    )
    grouped_layers: dict[str, list[Mapping[str, object]]] = {"L1": [], "L2": []}
    for item in attempts:
        validation = item.get("validation")
        layers = validation.get("layers", []) if isinstance(validation, Mapping) else []
        for layer in layers:
            level = str(layer.get("level")) if isinstance(layer, Mapping) else ""
            if level in grouped_layers:
                grouped_layers[level].append(layer)
    findings: list[dict[str, object]] = []
    l2_member_results: list[dict[str, object]] = []
    typed_l2_members: list[ProgramL2MemberResult] = []
    parsed_l2_results: dict[str, L2FragmentResult] = {}
    raw: object = {}
    if report_path.is_file():
        raw = json.loads(report_path.read_text(encoding="utf-8"))
    report_findings = raw.get("findings", []) if isinstance(raw, Mapping) else []
    if isinstance(report_findings, list):
        for index, finding in enumerate(report_findings):
            if not isinstance(finding, Mapping):
                continue
            fragment = finding.get("fragment")
            fragment_id = (
                str(fragment.get("id", "")) if isinstance(fragment, Mapping) else ""
            )
            finding_id = f"finding:{index}:{fragment_id}"
            final = final_by_finding.get(finding_id, {})
            validation = final.get("validation") if isinstance(final, Mapping) else None
            completed = (
                validation.get("completedLevels", [])
                if isinstance(validation, Mapping) else []
            )
            layers = validation.get("layers", []) if isinstance(validation, Mapping) else []
            level_status = {
                str(layer.get("level")): str(layer.get("status", "inconclusive"))
                for layer in layers
                if isinstance(layer, Mapping) and isinstance(layer.get("level"), str)
            }
            for level in ("L0", "L1", "L2", "L3"):
                level_status.setdefault(level, "not_run")
            requirement = requirement_by_finding.get(finding_id)
            required_dimensions = (
                [item.value for item in parse_l2_dimensions(
                    requirement.get("requiredDimensions", []))]
                if isinstance(requirement, Mapping) else []
            )
            requirement_disposition = (
                str(requirement.get("disposition", "inconclusive"))
                if isinstance(requirement, Mapping) else "inconclusive"
            )
            candidate_outcome = str(finding.get("translationOutcome", "")) in {
                "emitted", "strengthened", "functional_fallback"
            }
            l2_layer = next((
                layer for layer in layers
                if isinstance(layer, Mapping) and layer.get("level") == "L2"
            ), None)
            parsed_l2: L2FragmentResult | None = None
            interface_result = None
            if static_l2 and isinstance(l2_layer, Mapping):
                interface_result = json.loads(str(l2_layer["detail"]))
                if (interface_result["schemaVersion"] != interface_l2.RESULT
                        or interface_result["findingId"] != finding_id
                        or interface_result["status"] != l2_layer["status"]
                        or interface_result["requirementIdentity"] != requirement["requirementIdentity"]
                        or interface_l2.identity(interface_result) != l2_layer["evidenceIdentity"]):
                    raise ValueError("l2.interface.linkage-mismatch")
            elif isinstance(l2_layer, Mapping):
                try:
                    detail = json.loads(str(l2_layer.get("detail", "")))
                    if not isinstance(detail, Mapping):
                        raise ValueError("L2 fragment result detail is not an object")
                    parsed_l2 = L2FragmentResult.from_dict(detail)
                    if (parsed_l2.fragment_id != fragment_id
                            or parsed_l2.evidence_identity
                            != str(l2_layer.get("evidenceIdentity", ""))):
                        raise ValueError("L2 fragment result/layer identity mismatch")
                except (ValueError, TypeError, json.JSONDecodeError):
                    parsed_l2 = None
            if parsed_l2 is not None and has_l2_requirement_manifest:
                expected_dimensions = tuple(required_dimensions)
                if (not isinstance(requirement, Mapping)
                        or parsed_l2.requirement_identity
                        != str(requirement.get("requirementIdentity", ""))
                        or tuple(item.value for item in parsed_l2.required_dimensions)
                        != expected_dimensions):
                    parsed_l2 = None
            if parsed_l2 is not None:
                parsed_l2_results[fragment_id] = parsed_l2
            if static_l2 and request.selected_attempt_ids and final.get(
                    "attemptArtifactId") not in request.selected_attempt_ids:
                l2_required, l2_status = False, "not_run"
            elif has_l2_requirement_manifest:
                # A stale/incomplete requirement manifest must not silently remove
                # a translated fragment from the program-level L2 denominator.
                l2_required = candidate_outcome and requirement_disposition != "not_applicable"
                if not isinstance(requirement, Mapping) or requirement_disposition == "inconclusive":
                    l2_status = "inconclusive"
                elif not l2_required:
                    l2_status = "not_applicable"
                elif interface_result is not None:
                    l2_status = interface_result["status"]
                elif parsed_l2 is not None:
                    l2_status = parsed_l2.status.value
                else:
                    l2_status = "inconclusive" if isinstance(l2_layer, Mapping) else "not_run"
            else:
                l2_required = parsed_l2 is not None
                l2_status = (
                    parsed_l2.status.value if parsed_l2 is not None else "not_run"
                )
            l2_evidence = (
                str(l2_layer["evidenceIdentity"]) if interface_result is not None else
                parsed_l2.evidence_identity if parsed_l2 is not None else ""
            )
            uncovered_effects = tuple(sorted({
                reason for result in (
                    parsed_l2.dimension_results if parsed_l2 is not None else ()
                ) for reason in result.reason_codes
                if "coverage-mismatch" in reason or "uncovered" in reason
            }))
            typed_member = ProgramL2MemberResult(
                fragment_id, l2_required, parsed_l2, uncovered_effects,
            )
            typed_l2_members.append(typed_member)
            member = {
                "findingId": finding_id,
                "fragmentId": fragment_id,
                "attemptId": final.get("attemptArtifactId", ""),
                "required": l2_required,
                "requiredDimensions": required_dimensions,
                "requirementIdentity": (
                    str(requirement.get("requirementIdentity", ""))
                    if isinstance(requirement, Mapping) else ""
                ),
                "status": l2_status,
                "evidenceIdentity": l2_evidence,
                "fragmentResult": None if parsed_l2 is None else parsed_l2.to_dict(),
                "uncoveredObservableEffects": list(uncovered_effects),
                "programExecutionEvidenceIdentities": [],
            }
            if static_l2:
                member["requiredChecks"] = requirement.get("requiredChecks", []) if requirement else []
                member["compilerInterfaceResult"] = interface_result
            l2_member_results.append(member)
            findings.append({
                "findingId": finding_id,
                "fragmentId": fragment_id,
                "attemptId": final.get("attemptArtifactId", ""),
                "validationGroupId": (
                    validation_group_id if final.get("attemptArtifactId") in emitted_attempt_ids else ""
                ),
                "translationOutcome": finding.get("translationOutcome", ""),
                "translationKind": finding.get("translationKind", ""),
                "translationStageVerificationStatus": finding.get("verificationStatus", ""),
                "translationStageVerificationDetail": finding.get("verificationDetail", ""),
                "routeAuthorityDiagnostics": finding.get("routeAuthorityDiagnostics", []),
                "candidateArchived": bool(
                    isinstance(final, Mapping)
                    and final.get("translationOutcome") in {
                        "emitted", "strengthened", "functional_fallback"
                    }
                ),
                "publicationReplacementPresent": bool(finding.get("suggestedReplacement")),
                "finalEvaluationStatus": final.get("status", "not_run"),
                "completedLevels": completed,
                "levelStatus": level_status,
                "validationProfile": (
                    validation.get("profile", "")
                    if isinstance(validation, Mapping) else ""
                ),
                "validationIdentity": (
                    validation.get("validationIdentity", "")
                    if isinstance(validation, Mapping) else ""
                ),
                "reasonCodes": final.get("reasonCodes", []),
                "l2Requirement": requirement,
                "l2Result": member,
            })
    required_l2_members = [item for item in l2_member_results if item["required"]]
    execution_groups: dict[str, dict[str, set[str]]] = {}
    for fragment_id, fragment_result in parsed_l2_results.items():
        required_results = tuple(
            item for item in fragment_result.dimension_results
            if item.dimension in fragment_result.required_dimensions
        )
        # Each dimension may be produced by a distinct validator execution.
        # Preserve every complete execution tuple here; shared tuples across
        # fragments are still merged and later deduplicated at program scope.
        for item in required_results:
            if (item.execution_identity and item.source_observation_identity
                    and item.target_observation_identity):
                group = execution_groups.setdefault(item.execution_identity, {
                    "source": set(), "target": set(), "members": set()})
                group["source"].add(item.source_observation_identity)
                group["target"].add(item.target_observation_identity)
                group["members"].add(fragment_id)
    program_execution_evidence_items = []
    for execution_id, group in sorted(execution_groups.items()):
        source_id = aggregate_observation_identity(
            execution_id, "source", tuple(group["source"]))
        target_id = aggregate_observation_identity(
            execution_id, "target", tuple(group["target"]))
        program_execution_evidence_items.append(ProgramExecutionEvidence(
            execution_id, request.source_relative_path, source_id, target_id,
            sample_set_identity(source_id, target_id),
            tuple(sorted(group["members"])),
        ))
    program_execution_evidence = tuple(program_execution_evidence_items)
    required_fragment_ids = tuple(
        str(item["fragmentId"]) for item in required_l2_members
    )
    required_scopes = {
        item.fragment_result.claim_scope
        for item in typed_l2_members
        if item.required and item.fragment_result is not None
        and item.fragment_result.status is L2DimensionStatus.VERIFIED
    }
    # Program closure must preserve the claim actually established by its
    # required members.  A uniform approved-functional program is verified at
    # that scope; forcing every group through an architectural gate incorrectly
    # rewrote valid functional evidence as inconclusive.  Mixed-scope programs
    # remain conservative until a typed composite-scope relation is available.
    required_group_scope = (
        next(iter(required_scopes))
        if len(required_scopes) == 1
        else L2ClaimScope.ARCHITECTURAL
    )
    l2_group = ProgramL2GroupResult.close(
        program_id=request.source_relative_path,
        required_member_fragment_ids=required_fragment_ids,
        member_results=typed_l2_members,
        execution_evidence=program_execution_evidence,
        required_claim_scope=required_group_scope,
    )
    l2_group_status = (
        "not_run" if not has_l2_requirement_manifest and not required_l2_members
        else l2_group.status.value
    )
    if static_l2:
        statuses = [row["status"] for row in required_l2_members]
        if "failed" in statuses:
            l2_group_status = "failed"
        elif not statuses:
            l2_group_status = "not_applicable"
        elif all(status == "verified" for status in statuses):
            l2_group_status = "verified"
        elif all(status == "not_run" for status in statuses):
            l2_group_status = "not_run"
        else:
            l2_group_status = "inconclusive"
    evidence_by_fragment = {
        fragment_id: sorted({
            evidence.execution_identity for evidence in program_execution_evidence
            if fragment_id in evidence.member_fragment_ids
        })
        for fragment_id in parsed_l2_results
    }
    for member in l2_member_results:
        member["programExecutionEvidenceIdentities"] = (
            evidence_by_fragment.get(str(member["fragmentId"]), [])
            if member["required"] else []
        )
    default_group_status = {
        level: (
            _overall(tuple(ValidationStatus(str(item.get("status")))
                           for item in grouped_layers[level])).value
            if grouped_layers[level] else "not_run"
        )
        for level in ("L1", "L2")
    }
    default_group_status["L2"] = l2_group_status
    return {
        "schemaVersion": TRANSLATION_EVALUATION_LINK_SCHEMA,
        "translatedReportPath": request.translated_report,
        "translatedReportDigest": _digest_file(report_path) if report_path.is_file() else "",
        "attemptArchivePath": request.attempt_archive,
        "attemptArchiveDigest": _digest_file(archive_path) if archive_path.is_file() else "",
        "l2RequirementManifestPath": (
            l2_path.relative_to(work).as_posix() if not static_l2 and l2_path.is_file() else ""
        ),
        "l2RequirementManifestDigest": _digest_file(l2_path) if not static_l2 and l2_path.is_file() else "",
        "l2Requirements": l2_requirements,
        "l3RequirementManifestPath": (
            (l3_path.relative_to(work) if l3_path.is_relative_to(work) else l3_path).as_posix()
            if l3_path.is_file() else ""
        ),
        "l3RequirementManifestDigest": _digest_file(l3_path) if l3_path.is_file() else "",
        "l3Requirements": l3_requirements,
        "programExecutionEvidence": [
            item.to_dict() for item in program_execution_evidence
        ],
        "findings": findings,
        "validationGroups": ([] if not emitted_attempt_ids else [
            {
                **group_payload,
                "validationGroupId": validation_group_id,
                "level": level,
                "status": (
                    default_group_status[level]
                ),
                "evidenceIdentities": sorted({
                    str(item.get("evidenceIdentity")) for item in grouped_layers[level]
                    if isinstance(item.get("evidenceIdentity"), str)
                    and item.get("evidenceIdentity")
                }),
                "requiredMemberAttemptIds": (
                    sorted(str(item["attemptId"]) for item in required_l2_members
                           if item["attemptId"])
                    if level == "L2" else emitted_attempt_ids
                ),
                "memberResults": l2_member_results if level == "L2" else [],
                "programExecutionEvidenceIdentities": (
                    sorted({item.execution_identity for item in program_execution_evidence})
                    if level == "L2" else []
                ),
                "executionSampleCount": (
                    l2_group.execution_sample_count if level == "L2" else 0
                ),
                "l2GroupResult": l2_group.to_dict() if level == "L2" and not static_l2 else None,
            }
            for level in ("L1", "L2")
        ]),
    }


def persist_evaluation_result(result: Mapping[str, object], output: str | Path) -> None:
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(destination)
