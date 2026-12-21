"""Local FENCE.I elision ONLY under a declared immutable executable image.

The driver and source form one translation unit. The declaration excludes
other writers, dynamic code, executable aliases, signals and modified code
at entry. It is a deployment assumption, not a physical coherence test.
"""
from dataclasses import dataclass
from pathlib import Path
from hashlib import sha256
import json
import re
import subprocess

from .l3_trace_support import digest, identity
from .fence_context import closed_calls, _nodes

DOMAIN = "immutable-code-single-thread-static-text-v1"
SEMANTIC = "x86.immutable-instruction-stream.compiler-barrier.v1"
CODE = bytes.fromhex("0f100000")
MARKER = '__asm__ __volatile__("nop" ::: "memory");'
VERSION = "phase6-immutable-instruction-stream-v1"


def combined(path, binding):
    if binding["inputDomainId"] != DOMAIN:
        raise ValueError("ISS_DOMAIN_REQUIRED")
    files = {}
    for key in ("manifest", "harness"):
        p = Path(binding[key + "Path"])
        files[key] = p.read_bytes()
        if "sha256:" + sha256(files[key]).hexdigest() != binding[key + "Digest"]:
            raise ValueError("ISS_DRIVER_CHANGED")
    manifest = json.loads(files["manifest"])
    if (manifest["schemaVersion"] != "riscv2x86.explicit-harness.v1"
            or Path(manifest["sourceRelativePath"]).name != Path(path).name
            or manifest["inputDomainId"] != DOMAIN or
            (Path(binding["manifestPath"]).parent / manifest["harnessPath"]).resolve()
            != Path(binding["harnessPath"])):
        raise ValueError("ISS_DRIVER_MISMATCH")
    source = Path(path).read_bytes()
    driver = files["harness"]
    # Prevent preprocessor differences between inspected and built inputs.
    if any(re.search(rb"#|%:|\?\?|\\\r?\n|__asm__?\s+goto", b) for b in (source, driver)):
        raise ValueError("ISS_UNSUPPORTED_PREPROCESSING")
    return source + b"\n" + driver


def inspect(path, finding, binding, clang, sysroot, *, target=False):
    data = combined(path, binding)
    begin = finding.rewriteBeginOffset
    if not target and (not 0 <= begin < finding.rewriteEndOffset <= Path(path).stat().st_size
            or digest(path) != finding.sourceDigest or
            data[begin:finding.rewriteEndOffset] != finding.rawSourceText.encode()):
        raise ValueError("ISS_SOURCE_MISMATCH")
    if target:
        begin += len(data[begin:]) - len(data[begin:].lstrip())
        if not data[begin:].startswith(MARKER.encode()):
            raise ValueError("ISS_TARGET_MISMATCH")
    flags = (["--target=x86_64-linux-gnu"] if target else
             ["--target=riscv64-linux-gnu", "--sysroot=" + sysroot, "-march=rv64gc", "-mabi=lp64d"])
    proc = subprocess.run([clang, *flags, "-std=gnu11", "-O2", "-Xclang", "-ast-dump=json",
                           "-fsyntax-only", "-x", "c", "-"], input=data, check=True,
                          capture_output=True, timeout=60)
    if data != combined(path, binding):
        raise ValueError("ISS_INPUT_CHANGED")
    tree = json.loads(proc.stdout)
    calls = closed_calls(tree, finding.fragment.enclosingFunction, begin)
    # Only scalar automatic initialization, pure expressions and reviewed
    # direct calls. No stores, pointer arithmetic writes or implicit execution.
    for node in _nodes(tree):
        kind = node.get("kind")
        if (kind in {"CompoundAssignOperator", "AddrLabelExpr", "StmtExpr", "GCCAsmStmtInvalid",
                     "VAArgExpr", "IndirectGotoStmt", "MSAsmStmt", "AtomicExpr", "ArraySubscriptExpr"}
                or (kind == "BinaryOperator" and node.get("opcode") == "=")
                or (kind == "UnaryOperator" and node.get("opcode") in {"++", "--", "*"})
                or (kind == "VarDecl" and node.get("storageClass") in {"extern", "static"})
                or (kind == "GCCAsmStmt" and (node.get("inner") or node.get("isAsmGoto")))):
            raise ValueError("ISS_UNPROVED_EFFECT")
    return calls


@dataclass(frozen=True)
class Context:
    scope: dict


def bind(source, finding, binding, clang, sysroot):
    fragment = finding.fragment
    join = getattr(fragment, "compilerFragmentJoin", None) or {}
    if (join.get("disposition") != "matched" or join.get("fragmentId") != fragment.id
            or not join.get("candidateIdentity") or not join.get("closureIdentity")):
        raise ValueError("ISS_COMPILER_BINDING_REQUIRED")
    calls = inspect(source, finding, binding, clang, sysroot)
    scope = dict(deploymentContract=DOMAIN, fragmentId=fragment.id, function=fragment.enclosingFunction,
                 sourceDigest=finding.sourceDigest, driver=binding, reachableCalls=list(map(list, calls)),
                 sourceMechanism="fence.i", targetMechanism="compiler-barrier-with-nop-marker",
                 basis="declared-immutable-text-and-restricted-call-graph", scope="local-hart")
    return Context(dict(scope, scopeIdentity=identity(scope)))


def valid_scope(scope):
    if not isinstance(scope, dict):
        return False
    body = {k: v for k, v in scope.items() if k != "scopeIdentity"}
    driver = scope.get("driver")
    return (scope.get("deploymentContract") == DOMAIN and scope.get("scope") == "local-hart"
            and scope.get("sourceMechanism") == "fence.i"
            and scope.get("targetMechanism") == "compiler-barrier-with-nop-marker"
            and scope.get("basis") == "declared-immutable-text-and-restricted-call-graph"
            and bool(scope.get("fragmentId")) and bool(scope.get("function"))
            and bool(scope.get("reachableCalls")) and isinstance(driver, dict)
            and driver.get("inputDomainId") == DOMAIN
            and all(isinstance(h, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", h)
                    for h in (scope.get("sourceDigest"), driver.get("manifestDigest"),
                              driver.get("harnessDigest")))
            and scope.get("scopeIdentity") == identity(body))


def proof_payload(scope, environment, cpu):
    from .instruction_stream_sync_contracts import ImmutableStreamContract, prove_instruction_stream_sync
    proof = prove_instruction_stream_sync(ImmutableStreamContract(scope, environment, cpu),
                                           target_cpu_profile_id=cpu)
    if not proof.approved:
        raise ValueError(proof.reason_code)
    return dict(scope=scope, environment=environment, cpu=cpu, phase6Proof=proof.proof_payload,
                source=CODE.hex(), replacement=MARKER, semantic=SEMANTIC)


def approve(context, env, machine_code):
    from .translate import _approval_digest
    from .instruction_stream_sync_contracts import instruction_stream_environment_id
    bound = getattr(env, "closed_fence_context", None)
    model = context.sourceModel
    if (not isinstance(bound, Context) or machine_code != CODE or env.compiler_family != "gnu"
            or not env.supports_gnu_inline_asm or bound.scope["fragmentId"] != context.fragment.id
            or not model.memory.has_instruction_barrier or not model.shell.is_volatile
            or model.shell.clobbers != ("memory",) or model.operands.operands
            or model.control_flow.has_asm_goto or model.shell.has_external_control_flow):
        return None
    scope = bound.scope
    payload = proof_payload(scope, instruction_stream_environment_id(env), env.target_cpu_profile_id)
    return dict(artifactVersion=VERSION, proofStatus="approved", preservationMode="architecture_equivalent",
                sourceFragmentId=context.fragment.id, sourceModelId="phase6a:" + context.fragment.id,
                preservationDecisionId="phase6a:immutable-local-fetch", planId="x86.immutable-code.elision",
                constraintsId="immutable:" + scope["scopeIdentity"], proofIdentity=identity(payload),
                proofPayload=payload, targetEnvironmentId=payload["environment"], targetCatalogVersion=VERSION,
                rendererId=SEMANTIC, rendererVersion="v1", rendererContractId=SEMANTIC,
                rendererSemanticContractId=SEMANTIC, replacementKind="instruction_stream_elision",
                sourceSliceDigest=_approval_digest(context.fragment.rawAsmText),
                replacementDigest=_approval_digest(MARKER), orderingProofScope=scope,
                shellSemanticsPreserved=True, microarchitectureSemanticsPreserved=False,
                requiredHeaders=[], requiredLibraries=[])


def check(approval, replacement):
    scope = approval["orderingProofScope"]
    payload = proof_payload(scope, approval["targetEnvironmentId"], approval["proofPayload"]["cpu"])
    if (approval["artifactVersion"] != VERSION or approval["proofStatus"] != "approved"
            or approval["planId"] != "x86.immutable-code.elision"
            or approval["sourceFragmentId"] != scope["fragmentId"]
            or approval["constraintsId"] != "immutable:" + scope["scopeIdentity"]
            or approval["rendererSemanticContractId"] != SEMANTIC or replacement.strip() != MARKER
            or approval["proofPayload"] != payload or approval["proofIdentity"] != identity(payload)):
        raise ValueError("ISS_INVALID_IMMUTABLE_BINDING")
