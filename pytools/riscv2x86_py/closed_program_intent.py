"""Derive bounded execution requirements from approved translation facts only."""
from . import fence_context as rw, immutable_sync as sync
from .l3_intent_requirements import INTENT_SCHEMA, _hash, _sha, parse_l3_intent_profile
from .l3_trace_support import identity


def derive(finding):
    a = finding.get("approvalArtifact") or {}
    scope = a.get("orderingProofScope") or {}
    domain = scope.get("deploymentContract")
    if domain not in (rw.ISOLATED, sync.DOMAIN) or finding.get("translationOutcome") != "emitted":
        return None
    fragment = finding["fragment"]
    fid = fragment["id"]
    source = _sha(finding["sourceDigest"], "source")
    proof = _sha(a["proofIdentity"], "proof")
    boundary = _sha(scope["scopeIdentity"], "boundary")
    if (not a["replacementDigest"] or a["proofStatus"] != "approved" or a["sourceFragmentId"] != fid
            or scope["fragmentId"] != fid or scope["sourceDigest"] != source
            or scope["function"] != fragment["enclosingFunction"]
            or boundary not in a["constraintsId"] or a["shellSemanticsPreserved"] is not True):
        raise ValueError("closed-program.unbound-approval")
    code = bytes.fromhex(finding["machineCodeHex"])
    if domain == sync.DOMAIN:
        sync.check(a, sync.MARKER)
        if code != sync.CODE:
            raise ValueError("closed-program.invalid-instruction-stream")
        prop = "immutable-local-fetch.executed-marker"
    else:
        from .l2_effect_proof import identity as fact_identity
        facts = dict(a["l2EffectProofFacts"])
        if (facts.pop("factsIdentity") != fact_identity(facts) or facts["complete"] is not True
                or facts["proofIdentity"] != proof or facts["fragmentId"] != fid
                or facts["constraintIdentity"] != a["constraintsId"]
                or facts["planIdentity"] != a["planId"]):
            raise ValueError("closed-program.proof-mismatch")
        order = rw._closed_order(code)
        calls = scope["reachableCalls"]
        if (not order or a["rendererSemanticContractId"] != rw.MFENCE or not isinstance(calls, list)
                or rw.ClosedFenceContext(source, fid, scope["function"], order, calls).scope() != scope):
            raise ValueError("closed-program.invalid-order")
        prop = "ordinary-memory.executed-fence"
    body = dict(schemaVersion=INTENT_SCHEMA, fragmentId=fid,
                programId=_hash([source, domain, scope.get("driver")]),
                intentKind="execution_mechanism", experimentClasses=["execution_mechanism"],
                sourceIntent=prop, approvedTargetRelationIdentity=_hash([proof, boundary,
                    a["rendererSemanticContractId"], a["replacementDigest"]]),
                requiredProperties=[dict(propertyId=prop, dimension="execution_mechanism", unit="program")],
                sourceCapabilities=["rv64.single-step"], targetCapabilities=["x86_64.single-step"],
                observationBoundary=dict(kind=domain, identity=boundary),
                notClaimedProperties=["physical-memory-order", "production-acceptance"],
                producer=dict(kind="translation-proof", producerIdentity=_hash(a), proofIdentity=proof),
                complete=True)
    return parse_l3_intent_profile(dict(body, profileIdentity=_hash(body)), fragment_id=fid)


def checked_row(report, manifest):
    from .l3_intent_requirements import classify_l3_requirements, parse_l3_requirement_manifest
    finding, = report["findings"]
    if finding.get("l3IntentProfile") is not None or finding.get("l3IntentDisposition") is not None:
        raise ValueError("closed-program.conflicting-intent")
    expected = classify_l3_requirements(report).to_dict()
    row, = parse_l3_requirement_manifest(manifest).requirements
    if manifest != expected or row["eligibilityStatus"] != "eligible":
        raise ValueError("closed-program.requirement-mismatch")
    return row


def invocation(row, build, prior):
    from .closed_program import CONTRACT
    return dict(contractSchemaVersion=CONTRACT, providerInvoked=True, providerId="closed-program.execution", providerKind="automatic",
                intentRequirementIdentity=row["requirementIdentity"],
                executionIdentity=identity([row["requirementIdentity"], build["requirementIdentity"], prior]))


def checked_scope(row, evidence):
    """Bind an independently audited result to exactly its declared program property."""
    properties = {
        "bounded_closed_program_fence": "ordinary-memory.executed-fence",
        "bounded_immutable_instruction_stream": "immutable-local-fetch.executed-marker",
    }
    scope = evidence.get("claimScope")
    if (scope not in properties or evidence.get("status") != "verified"
            or row["eligibilityStatus"] != "eligible"
            or row["fragmentId"] != evidence.get("fragmentId")
            or row["requirementIdentity"] != evidence.get("requirementIdentity")
            or row["requiredProperties"] != [dict(propertyId=properties[scope],
                                                   dimension="execution_mechanism", unit="program")]):
        raise ValueError("closed-program.scope-property-mismatch")
    return scope
