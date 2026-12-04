"""Scope captured-project L3 to observable, declared microarchitecture properties."""
import json
import re

from .l2_effect_proof import identity as interface_identity
from .validation_status import ValidationStatus

POLICY = "declared-microarchitecture-properties.v1"
CLAIM_SCOPE = "declared_microarchitecture_properties"
INTERFACE_SCOPE = "compiler-and-c-interface"
CACHE_INPUT = ("memory.fragment-access", "access_pattern", "fragment")
SUPPORTED = {"cache_model", "performance_trend", "execution_mechanism"}
SHA = re.compile(r"sha256:[0-9a-f]{64}")


def select(requirement):
    """Classify once per finding. Keep the original declaration for auditing."""
    props = requirement["requiredProperties"]
    required = scoped_properties(requirement)
    cache_input = any(item["dimension"] == "cache_model" for item in required)
    evidence_only = [
        item for item in props
        if cache_input and (item["propertyId"], item["dimension"], item["unit"]) == CACHE_INPUT
    ]
    outside = [item for item in props if item not in required and item not in evidence_only]
    eligibility = requirement["eligibilityStatus"]
    if eligibility == "not_applicable":
        status, reasons = "not_applicable", ["l3.scope.explicit-no-intent"]
    elif eligibility != "eligible":
        status, reasons = eligibility, requirement["reasonCodes"]
    elif not required:
        status, reasons = "outside_scope", ["l3.scope.no-microarchitecture-property"]
    else:
        status, reasons = "required", []
    return {
        "findingId": requirement["findingId"], "fragmentId": requirement["fragmentId"],
        "requirementIdentity": requirement["requirementIdentity"],
        "status": status, "requiredProperties": required, "evidenceOnlyProperties": evidence_only,
        "outsideScopeProperties": outside, "reasonCodes": reasons,
    }


def scoped_properties(requirement):
    return [item for item in requirement["requiredProperties"] if item["dimension"] in SUPPORTED]


def interface_prerequisites(prior, artifact, requirement, attempt_binding):
    """Consume Phase235 L2 evidence without upgrading it to an ISA claim."""
    from .l2_compiler_interface import RESULT
    from .translation_validation import ValidationLayerResult

    if (not isinstance(prior, tuple) or len(prior) != 3
            or any(not isinstance(layer, ValidationLayerResult) for layer in prior)
            or tuple(layer.level.value for layer in prior) != ("L0", "L1", "L2")
            or any(layer.status is not ValidationStatus.VERIFIED
                   or not SHA.fullmatch(layer.evidence_identity) for layer in prior)):
        raise ValueError("l3.scope.prerequisite-evidence-missing")
    detail = json.loads(prior[2].detail)
    if (not isinstance(detail, dict) or detail.get("schemaVersion") != RESULT
            or detail.get("scope") != INTERFACE_SCOPE or detail.get("status") != "verified"
            or detail.get("fragmentId") != getattr(artifact, "fragment_id", None)
            or detail.get("fragmentId") != requirement["fragmentId"]
            or detail.get("findingId") != requirement["findingId"]
            or (detail.get("attemptId"), detail.get("candidateManifestId")) != attempt_binding
            or detail.get("reasonCodes") != []
            or interface_identity(detail) != prior[2].evidence_identity
            or any(not isinstance(detail.get(field), str) or not SHA.fullmatch(detail[field])
                   for field in ("attemptId", "candidateManifestId", "requirementIdentity",
                                 "shellRelationIdentity"))):
        raise ValueError("l3.scope.invalid-compiler-interface-evidence")
    checks = detail.get("checks")
    if (not isinstance(checks, list) or not checks
            or any(not isinstance(check, dict) or check.get("status") != "verified"
                   for check in checks)
            or not any(check.get("property") == "compiler_visibility" for check in checks)):
        raise ValueError("l3.scope.compiler-interface-checks-incomplete")
    return INTERFACE_SCOPE
