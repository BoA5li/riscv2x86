"""Verify the ordering property of a proof-approved WB fence from compiled regions."""
from .fence_semantics import BASE_ORDER_FENCE_CONTRACTS, READ_FENCE_CONTRACT
from .l3_fence_machine import mechanism
from .l3_trace_support import identity


def compare_ordering(source_bytes, target_bytes, approval, deployment):
    """Replay only the directional ordering property, pairing it with static L2."""
    contract_id = approval.get("rendererSemanticContractId")
    if contract_id not in BASE_ORDER_FENCE_CONTRACTS:
        raise ValueError("L3_SCOPED_FENCE_CONTRACT_UNSUPPORTED")
    domain, guaranteed = BASE_ORDER_FENCE_CONTRACTS[contract_id]
    if deployment != domain or approval.get("proofStatus") != "approved":
        raise ValueError("L3_SCOPED_FENCE_DEPLOYMENT_OR_APPROVAL_MISMATCH")

    source = mechanism(source_bytes, 243)
    if (source["kind"] != "partial-or-io-fence" or not source["orderedPairs"]
            or any(access not in {"R", "W"} for pair in source["orderedPairs"] for access in pair)):
        raise ValueError("L3_SCOPED_FENCE_SOURCE_ENCODING_UNSUPPORTED")
    required = source["orderedPairs"]
    relation = ("source-read-order-refinement" if contract_id == READ_FENCE_CONTRACT
                else "source-access-order-refinement")
    if approval.get("orderingProofScope") != {
        "deploymentContract": domain, "relation": relation, "requiredPairs": required,
    }:
        raise ValueError("L3_SCOPED_FENCE_SOURCE_PROOF_MISMATCH")
    if target_bytes:
        raise ValueError("L3_SCOPED_FENCE_TARGET_REGION_NOT_EMPTY")
    uncovered = set(map(tuple, required)) - set(guaranteed)
    if uncovered:
        raise ValueError("L3_SCOPED_FENCE_UNCOVERED_ORDER_PAIRS:" + repr(sorted(uncovered)))

    body = {
        "schemaVersion": "riscv2x86.l3-scoped-fence-order.v1",
        "propertyId": "sync.ordering-contract",
        "status": "verified",
        "sourceMachineMechanism": source,
        "targetRegionByteCount": 0,
        "requiredPairs": required,
        "guaranteedPairs": [list(pair) for pair in guaranteed],
        "deploymentContract": domain,
        "targetSemanticContract": contract_id,
        "relation": relation,
        "physicalMemoryOrderMeasured": False,
        "wholeProgramEquivalenceClaimed": False,
    }
    return dict(body, resultIdentity=identity(body))
