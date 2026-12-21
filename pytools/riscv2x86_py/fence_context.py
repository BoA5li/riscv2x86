"""Closed program scope for ordinary R/W fences in isolated executions.

Only defined C executions with ordinary coherent private memory, a single
caller thread, normal startup and trusted libc are covered. This is not an
open-world contract for exported functions or asynchronous observers.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from .fence_semantics import FenceOrderObligations, RW_PAIRS
from .l3_trace_support import identity

MFENCE = "x86.gnu-att.mfence.ordinary-rw.v2"
ISOLATED = "isolated-main-private-wb-no-asynchronous-observers.v1"
# Only nonempty ordinary-memory masks. Decoding also excludes nonzero fm and FENCE.I.
CLOSED_ORDERS = frozenset(f"{a}_{b}" for a in ("r", "w", "rw") for b in ("r", "w", "rw"))


@dataclass(frozen=True)
class ClosedFenceContext:
    source_digest: str
    fragment_id: str
    function: str
    source_order: str
    calls: tuple[tuple[str, str], ...]
    domain: str = ISOLATED

    def scope(self):
        before, after = self.source_order.upper().split("_")
        order = FenceOrderObligations(tuple((a, b) for a in before for b in after), RW_PAIRS, True)
        scope = {"deploymentContract": self.domain, "sourceDigest": self.source_digest,
                 "fragmentId": self.fragment_id, "function": self.function,
                 "sourceOrdering": self.source_order, "targetOrdering": "rw_rw",
                 "relation": "equivalent-in-isolated-execution",
                 "requiredPairs": [list(p) for p in order.required],
                 "additionalPairs": [list(p) for p in order.extra],
                 "reachableCalls": [list(p) for p in self.calls],
                 "basis": "no-independent-observer-of-private-memory"}
        return dict(scope, scopeIdentity=identity(scope))


def _nodes(node):
    yield node
    for child in node.get("inner", ()):
        yield from _nodes(child)


def _unwrap(node):
    while node.get("kind") in ("ImplicitCastExpr", "ParenExpr") and len(node.get("inner", [])) == 1:
        node = node["inner"][0]
    return node


def _output(name, args):
    # Inspect actual arguments, never the unused ABI register slots.
    literal = _unwrap(args[0]) if args else {}
    if literal.get("kind") != "StringLiteral":
        return False
    if name == "puts":
        return len(args) == 1
    fmt = literal.get("value", "")
    if not fmt or not fmt.startswith('"') or not fmt.endswith('"'):
        return False
    # Only integer conversions and literal %% have no pointer effects.
    fmt = fmt.replace("%%", "")
    pattern = r"%[-+ #0]*[0-9]*(?:\.[0-9]*)?(?:hh|ll|[hljzt])?[diouxXc]"
    if "%" in re.sub(pattern, "", fmt) or len(re.findall(pattern, fmt)) != len(args) - 1:
        return False
    return all(re.fullmatch(r"(?:(?:unsigned|signed|short|long|int|char|_Bool) ?)+",
                            a["type"].get("desugaredQualType", a["type"]["qualType"]))
               for a in args[1:])


def closed_calls(tree, owner, offset):
    definitions = {}
    redirected = set()
    for node in tree.get("inner", []):
        kind = node.get("kind")
        if kind == "FileScopeAsmDecl" or any(x.get("kind") in {
                "ConstructorAttr", "DestructorAttr", "AliasAttr", "IFuncAttr",
                "SectionAttr"} for x in node.get("inner", ())):
            raise ValueError("fence.context.implicit-execution")
        if kind == "FunctionDecl":
            if any(x.get("kind") == "AsmLabelAttr" for x in node.get("inner", [])):
                redirected.add(node["name"])
            for body in node.get("inner", []):
                if body.get("kind") == "CompoundStmt":
                    definitions[node["name"]] = body
    todo, seen, calls, sites = ["main"], set(), [], []
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        if name in redirected or name not in definitions:
            raise ValueError("fence.context.unresolved-entry:" + name)
        seen.add(name)
        for n in _nodes(definitions[name]):
            kind = n.get("kind", "")
            if kind in {"CleanupAttr", "AsmLabelAttr"}:
                raise ValueError("fence.context.implicit-call")
            if kind in {"DeclRefExpr", "MemberExpr", "ArraySubscriptExpr", "UnaryOperator"}:
                ty = n.get("type") or {}
                spelling = ty.get("desugaredQualType") or ty.get("qualType", "")
                if re.search(r"\b(?:volatile|_Atomic)\b", spelling):
                    raise ValueError("fence.context.nonordinary-access")
            if kind == "GCCAsmStmt":
                sites.append((name, n["range"]["begin"].get("offset")))
            if kind in {"AtomicExpr", "MSAsmStmt", "IndirectGotoStmt"} or kind.startswith("OMP"):
                raise ValueError("fence.context.nonordinary-access")
            if kind != "CallExpr":
                continue
            callee, *args = n["inner"]
            ref = _unwrap(callee).get("referencedDecl", {})
            if ref.get("kind") != "FunctionDecl":
                raise ValueError("fence.context.indirect-call")
            target = ref["name"]
            if target in redirected:
                raise ValueError("fence.context.redirected-call")
            if target in definitions:
                todo.append(target)
            elif target not in {"printf", "puts"} or not _output(target, args):
                raise ValueError("fence.context.unknown-external-effect:" + target)
            calls.append((name, target))
    if sites != [(owner, offset)]:
        raise ValueError("fence.context.unbound-or-multiple-asm")
    return tuple(sorted(calls))


def inspect_program(path, finding, clang, sysroot, *, target=False):
    path = Path(path).resolve()
    data = path.read_bytes()
    digest = "sha256:" + sha256(data).hexdigest()
    begin, end = finding.rewriteBeginOffset, finding.rewriteEndOffset
    if not target and (finding.sourceDigest != digest or not 0 <= begin < end <= len(data)
                       or data[begin:end] != finding.rawSourceText.encode()):
        raise ValueError("fence.context.source-binding")
    flags = (["--target=x86_64-linux-gnu"] if target else
             ["--target=riscv64-linux-gnu", "--sysroot=" + sysroot, "-march=rv64gc", "-mabi=lp64d"])
    result = subprocess.run([clang, *flags, "-std=gnu11", "-O2", "-Xclang", "-ast-dump=json",
                             "-fsyntax-only", str(path)], capture_output=True, timeout=90, check=True)
    if path.read_bytes() != data:
        raise ValueError("fence.context.source-changed")
    return closed_calls(json.loads(result.stdout), finding.fragment.enclosingFunction, begin)


def _closed_order(machine_code):
    from .l3_fence_machine import mechanism
    decoded = mechanism(machine_code, 243)
    if decoded["kind"] not in {"ordinary-rw-fence", "partial-or-io-fence"}:
        return None
    ordering = "_".join("".join(decoded[k]).lower() for k in ("predecessors", "successors"))
    return ordering if ordering in CLOSED_ORDERS else None


def bind_context(path, finding, clang, sysroot, machine_code):
    ordering = _closed_order(machine_code)
    if ordering is None:
        return None
    return _bind_order(path, finding, clang, sysroot, ordering)


def _bind_order(path, finding, clang, sysroot, ordering):
    calls = inspect_program(path, finding, clang, sysroot)
    return ClosedFenceContext(finding.sourceDigest, finding.fragment.id,
                              finding.fragment.enclosingFunction, ordering, calls)


def eligible(source, env):
    ctx = getattr(env, "closed_fence_context", None)
    barrier = source.barrier
    return (isinstance(ctx, ClosedFenceContext) and ctx.domain == ISOLATED
            and ctx.source_order in CLOSED_ORDERS and ctx.source_order == barrier.ordering.value
            and barrier.scope.value == "system" and barrier.compiler_barrier
            and barrier.hardware_memory_barrier and not barrier.instruction_serializing
            and not source.memory.reads_memory and not source.memory.writes_memory
            and source.shell.is_volatile and source.shell.clobbers == ("memory",)
            and env.compiler_family == "gnu" and "x86:hardware_fence" in env.available_features)


def try_bind_context(path, finding, clang, sysroot, machine_code, *, diagnostic=None):
    """Record why an optional proof was unavailable without granting a fallback."""
    info = diagnostic if diagnostic is not None else {}
    try:
        order = _closed_order(machine_code)
        if order is None:
            return None
        join = finding.fragment.compilerFragmentJoin or {}
        if (join.get("disposition") != "matched" or join.get("fragmentId") != finding.fragment.id
                or not join.get("candidateIdentity") or not join.get("closureIdentity")):
            info.update(status="fragment_binding_missing",
                        reason=join.get("reasonCode") or "compiler.fragment-binding-missing")
            return None
        ctx = _bind_order(path, finding, clang, sysroot, order)
        info.update(status="proved", reason=order)
        return ctx
    except ValueError as exc:
        reason = str(exc)
        status = ("source_binding_invalid" if reason == "fence.context.source-binding" else
                  "context_unproved" if reason.startswith("fence.context.") else "analysis_error")
        info.update(status=status, reason=reason)
    except (OSError, TypeError, KeyError, AttributeError, subprocess.SubprocessError) as exc:
        info.update(status="analysis_error", reason=f"{type(exc).__name__}: {exc}")
    return None
