"""Bind the static compiler interface independently of the L3 observation."""
import json
from pathlib import Path

from .l3_scoped_policy import interface_prerequisites
from .validation_status import PreservationMode, ValidationStatus


def route_scope(prior, artifact, requirement, binding, report=None):
    from .l2_compiler_interface import RESULT, requirements

    body = json.loads(prior[2].detail)
    if not isinstance(body, dict):
        raise ValueError("l3.route.invalid-l2-detail")
    if body.get("schemaVersion") != RESULT:
        # Retain legacy routes only for their original, explicit claim.
        if binding is not None or "scope" in body or body.get("claimScope") != "architectural":
            raise ValueError("l3.route.architectural-prerequisite-required")
        return "architectural"
    if ("claimScope" in body or artifact.preservation_mode not in
            (PreservationMode.ARCHITECTURE_EQUIVALENT,
             PreservationMode.MICROARCHITECTURE_INTENT_PRESERVED)):
        raise ValueError("l3.route.invalid-interface-claim")
    scope = interface_prerequisites(prior, artifact, requirement, binding)
    if report is not None:
        row, = [item for item in requirements(report)["requirements"]
                if item["fragmentId"] == requirement["fragmentId"]]
        if (row["disposition"] != "required" or
                body["requirementIdentity"] != row["requirementIdentity"] or
                body["checks"] != [{"property": name, "status": "verified"}
                                   for name in row["requiredChecks"]] or
                ("contractIdentity" in row and
                 row["contractIdentity"] != body["shellRelationIdentity"])):
            raise ValueError("l3.route.interface-requirement-mismatch")
    return scope


def replay_scope(evaluation, attempt, artifact, requirement, contract):
    from .translation_validation import ValidationLayerResult, ValidationLevel
    from .l2_compiler_interface import REQUIREMENTS, RESULT, requirements
    from .l2_eligibility import validate_l2_requirement_manifest
    try:
        layers = attempt["validation"]["layers"]
        prior = tuple(ValidationLayerResult(
            ValidationLevel(layer["level"]), ValidationStatus(layer["status"]),
            layer["evidenceIdentity"], layer.get("detail", "")) for layer in layers[:3])
        body = json.loads(prior[2].detail)
        link = evaluation["translationEvaluationLink"]
        deployment = contract["deployment"]
    except (AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("l3.route.invalid-prerequisites") from exc
    if (not all(isinstance(item, dict) for item in (link, body, deployment))
            or [p.level.value for p in prior] != ["L0", "L1", "L2"]
            or any(p.status != ValidationStatus.VERIFIED or not p.evidence_identity for p in prior)):
        raise ValueError("l3.route.invalid-prerequisites")

    linked = link.get("l2Requirements")
    if not isinstance(linked, dict) or linked.get("schemaVersion") != REQUIREMENTS:
        # Only the original architectural claim can use the non-interface path.
        # Missing static evidence must never turn a bound result into legacy data.
        if (body.get("claimScope") != "architectural" or "scope" in body
                or body.get("schemaVersion") == RESULT
                or {"candidateManifestId", "attemptId", "shellRelationIdentity"} & body.keys()):
            raise ValueError("l3.route.architectural-prerequisite-required")
        if "l2Requirements" in link:
            if not isinstance(linked, dict):
                raise ValueError("l3.route.invalid-legacy-manifest")
            validate_l2_requirement_manifest(linked)
            if not any(row["fragmentId"] == requirement["fragmentId"] == artifact.fragment_id
                       and row["findingId"] == requirement["findingId"]
                       for row in linked["requirements"]):
                raise ValueError("l3.route.legacy-fragment-mismatch")
        elif (body != {"claimScope": "architectural"} or "attemptArtifactId" in attempt
              or "candidateManifestId" in evaluation):
            raise ValueError("l3.route.missing-bound-manifest")
        return prior, route_scope(prior, artifact, requirement, None)

    if body.get("schemaVersion") != RESULT:
        raise ValueError("l3.route.interface-result-required")
    inputs = deployment.get("inputs")
    path = inputs.get("report") if isinstance(inputs, dict) else None
    if not isinstance(path, str) or not path.strip():
        raise ValueError("l3.route.interface-report-required")
    try:
        report = json.loads(Path(path).read_bytes())
        if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
            raise ValueError("invalid findings")
        rebuilt = requirements(report)
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as exc:
        raise ValueError("l3.route.invalid-interface-report") from exc
    if linked != rebuilt:
        raise ValueError("l3.route.stale-interface-manifest")
    binding = (attempt.get("attemptArtifactId"), evaluation.get("candidateManifestId"))
    return prior, route_scope(prior, artifact, requirement, binding, report)
