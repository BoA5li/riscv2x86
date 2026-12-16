import pytest

from riscv2x86_py.fence_semantics import WB_FENCE_CONTRACT, WB_FENCE_DOMAIN
from riscv2x86_py.l3_scoped_fence_order import compare_ordering


def approval(pairs):
    return {
        "proofStatus": "approved",
        "rendererSemanticContractId": WB_FENCE_CONTRACT,
        "orderingProofScope": {
            "deploymentContract": WB_FENCE_DOMAIN,
            "relation": "source-access-order-refinement",
            "requiredPairs": pairs,
        },
    }


@pytest.mark.parametrize(("encoding", "pairs"), [
    ("0f001001", [["W", "W"]]),
    ("0f001002", [["R", "W"]]),
    ("0f003002", [["R", "R"], ["R", "W"]]),
    ("0f001003", [["R", "W"], ["W", "W"]]),
])
def test_replays_directional_ordering(encoding, pairs):
    result = compare_ordering(bytes.fromhex(encoding), b"", approval(pairs), WB_FENCE_DOMAIN)
    assert result["status"] == "verified"
    assert result["requiredPairs"] == pairs
    assert result["targetRegionByteCount"] == 0
    assert result["physicalMemoryOrderMeasured"] is False


@pytest.mark.parametrize(("source", "target", "pairs", "domain", "reason"), [
    ("0f002001", "", [["W", "R"]], WB_FENCE_DOMAIN, "UNCOVERED_ORDER_PAIRS"),
    ("0f001001", "90", [["W", "W"]], WB_FENCE_DOMAIN, "TARGET_REGION_NOT_EMPTY"),
    ("0f001001", "", [["R", "R"]], WB_FENCE_DOMAIN, "SOURCE_PROOF_MISMATCH"),
    ("0f001001", "", [["W", "W"]], "", "DEPLOYMENT_OR_APPROVAL_MISMATCH"),
    ("0f001004", "", [["O", "W"]], WB_FENCE_DOMAIN, "SOURCE_ENCODING_UNSUPPORTED"),
])
def test_rejects_unsupported_or_mismatched_evidence(source, target, pairs, domain, reason):
    with pytest.raises(ValueError, match=reason):
        compare_ordering(bytes.fromhex(source), bytes.fromhex(target), approval(pairs), domain)
