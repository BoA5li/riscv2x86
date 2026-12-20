"""Bounded fence refinement, not a C seq_cst or concurrency proof.

R/W pairs refer only to ordinary coherent memory. Compiler ordering is an
independent obligation. Unknown kinds, I/O domains and scope conversions reject.
"""
from dataclasses import dataclass
import json

from .l3_trace_support import identity

DOMAIN = 'ordinary-coherent-memory'
RW_PAIRS = (('R', 'R'), ('R', 'W'), ('W', 'R'), ('W', 'W'))
C_ORDERS = {'relaxed', 'consume', 'acquire', 'release', 'acq_rel', 'seq_cst'}


def ordering_covers(source, target):
    if source == 'rw_rw' or target == 'rw_rw':
        # No conversion from an ISA fence to a C abstract order is inferred.
        return source == target == 'rw_rw'
    return target in {
        'relaxed': C_ORDERS,
        'consume': {'consume', 'acquire', 'acq_rel', 'seq_cst'},
        'acquire': {'acquire', 'acq_rel', 'seq_cst'},
        'release': {'release', 'acq_rel', 'seq_cst'},
        'acq_rel': {'acq_rel', 'seq_cst'}, 'seq_cst': {'seq_cst'},
    }.get(source, set())


def scope_covers(source, target, *, source_hardware=False):
    if source not in {'compiler', 'thread', 'system'} or target not in {'compiler', 'thread', 'system'}:
        return False
    # Only registered scope inclusion, never a generic numeric rank.
    return source == target or (not source_hardware and source == 'compiler' and target == 'system')


def refinement(source, target):
    """Tuples: compiler, hardware, ordering, scope; None means unproved."""
    sc, sh, so, ss = source; tc, th, to, ts = target
    if any(type(v) is not bool for v in (sc, sh, tc, th)):
        return None
    if not (sc or sh) or not (tc or th) or (sh and ss == 'compiler') or (th and ts == 'compiler'):
        return None
    if (sc and not tc) or (sh and not th) or not ordering_covers(so, to):
        return None
    if so == 'rw_rw' and (not sh or not th or ss != 'system' or ts != 'system'):
        return None
    if not scope_covers(ss, ts, source_hardware=sh):
        return None
    return 'exact' if source == target else 'strengthened'


def describe(compiler, hardware, ordering, scope):
    if refinement((compiler, hardware, ordering, scope), (compiler, hardware, ordering, scope)) is None:
        raise ValueError('FENCE_SEMANTIC_DOMAIN_INVALID')
    body = {'schemaVersion': 'riscv2x86.fence-ordering-domain.v1',
            'kind': 'isa-rw-fence' if ordering == 'rw_rw' else 'abstract-memory-order',
            'compilerOrdering': compiler, 'hardwareOrdering': hardware,
            'ordering': ordering, 'scope': scope,
            'memoryDomain': DOMAIN if hardware else 'compiler-only',
            'predecessors': ['R','W'] if ordering == 'rw_rw' else [],
            'successors': ['R','W'] if ordering == 'rw_rw' else [],
            'orderedPairs': [list(p) for p in RW_PAIRS] if ordering == 'rw_rw' else [],
            'globalSequentialConsistencyClaimed': False}
    return dict(body, domainIdentity=identity(body))


# Explicit deployment contract for ordinary loads in write-back coherent memory.
# The contract covers accesses across the compiler barrier, including callers.
READ_FENCE_CONTRACT = "x86.gnu-att.compiler-barrier.ordinary-read-order.v1"
READ_FENCE_DOMAIN = "deployment:ordinary-wb-load-order-refinement.v1"


WB_FENCE_CONTRACT = "x86.gnu-att.compiler-barrier.ordinary-wb-order.v1"
WB_FENCE_DOMAIN = "deployment:ordinary-wb-scalar-order-refinement.v1"
BASE_ORDER_FENCE_CONTRACTS = {
    READ_FENCE_CONTRACT: (READ_FENCE_DOMAIN, (("R", "R"),)),
    WB_FENCE_CONTRACT: (WB_FENCE_DOMAIN, (("R", "R"), ("R", "W"), ("W", "W"))),
}


def access_pairs(ordering):
    predecessors, successors = ordering.access_sets
    return tuple((before, after) for before in predecessors for after in successors)


@dataclass(frozen=True)
class FenceOrderObligations:
    """Compare one candidate with the source. This does not authorize rewriting."""
    required: tuple[tuple[str, str], ...]
    guaranteed: tuple[tuple[str, str], ...]
    applicable: bool

    def __post_init__(self):
        for pairs in (self.required, self.guaranteed):
            if (not isinstance(pairs, tuple) or not pairs or
                    any(pair not in RW_PAIRS for pair in pairs) or len(set(pairs)) != len(pairs)):
                raise ValueError("expected unique ordinary-memory R/W pairs")
        if type(self.applicable) is not bool:
            raise TypeError("expected boolean applicability")

    @property
    def missing(self):
        return tuple(p for p in self.required if p not in self.guaranteed)

    @property
    def extra(self):
        return tuple(p for p in self.guaranteed if p not in self.required)

    @property
    def covers(self):
        return self.applicable and not self.missing

    @property
    def decision(self):
        if self.missing:
            return "missing-required-order"
        if not self.applicable:
            return "target-inapplicable"
        if self.extra:
            return "context-proof-required"
        return "exact-order"

    def details(self):
        # The legacy fields compare contract sets even when deployment is absent.
        # Only a covering, applicable candidate can require context analysis.
        return {
            "requiredPairs": json.dumps(self.required),
            "candidateTargetPairs": json.dumps(self.guaranteed),
            "targetOrderApplicable": self.applicable,
            "uncoveredPairs": json.dumps(self.missing),
            "additionalTargetFencePairs": json.dumps(self.extra),
            "fenceOrderDecision": self.decision,
            "contextProofPairs": json.dumps(self.extra if self.covers else ()),
        }


def base_order_covers(contract_id, ordering, scope, environment):
    """Check the explicitly declared domain and all source ordering pairs."""
    if contract_id not in BASE_ORDER_FENCE_CONTRACTS or not hasattr(ordering, "access_sets"):
        return False
    domain, guaranteed_pairs = BASE_ORDER_FENCE_CONTRACTS[contract_id]
    applicable = (domain in environment.available_features
                  and environment.compiler_family == "gnu"
                  and getattr(scope, "value", None) == "system")
    try:
        return FenceOrderObligations(access_pairs(ordering), guaranteed_pairs, applicable).covers
    except (TypeError, ValueError):
        return False
