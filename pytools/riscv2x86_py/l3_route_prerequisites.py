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
    layers = attempt["validation"]["layers"]
    prior = tuple(ValidationLayerResult(
        ValidationLevel(layer["level"]), ValidationStatus(layer["status"]),
        layer["evidenceIdentity"], layer.get("detail", "")) for layer in layers[:3])
    binding = (attempt.get("attemptArtifactId"), evaluation.get("candidateManifestId"))
    from .l2_compiler_interface import REQUIREMENTS
    linked = evaluation.get("translationEvaluationLink", {}).get("l2Requirements") or {}
    report = json.loads(Path(contract["deployment"]["inputs"]["report"]).read_bytes())
    if linked.get("schemaVersion") == REQUIREMENTS:
        from .l2_compiler_interface import requirements
        if linked != requirements(report):
            raise ValueError("l3.route.stale-interface-manifest")
    else:
        binding = None
    return prior, route_scope(prior, artifact, requirement, binding, report)
