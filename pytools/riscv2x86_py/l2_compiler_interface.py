"""Check the compiler-facing contract of the actual materialized candidate."""
import json
import subprocess
from pathlib import Path

from .candidate_materialization import (
    _digest_bytes, _insert_headers, load_candidate_artifact_manifest,
)
from .l2_effect_proof import L2_EFFECT_PROOF_SCHEMA, identity, shell_relation_from_dict
from .translation_artifact_binding import translation_artifact_from_approval
from .translation_attempt import load_translation_attempt_archive
from .translation_validation import ValidationLayerResult, ValidationLevel
from .validation_status import ValidationStatus

from .l2_static_contract import STATIC_PATTERNS
from . import l2_fence_interface

VALIDATOR = "compiler-interface"
REQUIREMENTS = "riscv2x86.l2-compiler-interface-requirements.v1"
RESULT = "riscv2x86.l2-compiler-interface-result.v1"
EMITTED = {"emitted", "strengthened", "functional_fallback"}


def requirements(report):
    rows = []
    for index, finding in enumerate(report["findings"]):
        fragment = finding.get("fragment") or {}
        fragment_id = fragment.get("id", "")
        emitted = finding.get("translationOutcome") in EMITTED
        checks = []
        if emitted:
            if fragment.get("inputs") or fragment.get("outputs"):
                checks.append("operand_interface")
            checks.append("compiler_visibility")
            if (fragment.get("hasAsmGoto") or fragment.get("gotoLabels")
                    or fragment.get("hasExternalControlFlow")):
                checks.append("c_continuation")
        row = {
            "findingId": f"finding:{index}:{fragment_id}",
            "fragmentId": fragment_id,
            "disposition": "required" if emitted else "not_applicable",
            "reasonCodes": [] if emitted else ["l2.interface.no-translated-candidate"],
            "requiredChecks": checks,
        }
        contract = (finding.get("approvalArtifact") or {}).get("compilerInterfaceContract")
        if emitted and isinstance(contract, dict):
            row["contractIdentity"] = contract.get("contractIdentity")
        rows.append(dict(row, requirementIdentity=identity(row)))
    return {"schemaVersion": REQUIREMENTS, "requirements": rows}


def descriptor():
    return {"type": VALIDATOR, "config": {
        "reportPath": "${TRANSLATED_REPORT}", "archivePath": "${ATTEMPT_ARCHIVE}",
        "sourceRoot": "${SOURCE_ROOT}", "workDirectory": "${WORK_DIR}",
        "findingId": "${FINDING_ID}", "attemptId": "${ATTEMPT_ID}",
    }}


_SYSTEM_FIELDS = ('operation', 'scope', 'clang', 'clangDigest', 'frontendDigest')


def system_descriptor(config):
    missing = [key for key in _SYSTEM_FIELDS if key not in config]
    if missing:
        raise ValueError('SYSTEM_INTERFACE_CONFIG_MISSING:' + ','.join(missing))
    result = descriptor()
    result['config']['systemInterface'] = {k: config[k] for k in _SYSTEM_FIELDS}
    return result


def _system_interface(binding, report, source, target, finding, artifact, replacement, edit):
    from .approved_replacement import approved_replacement
    from .automatic_l2_authority import _system_runtime_authority_checked
    from .controlled_system_scope import scope, target_scope
    from .controlled_system_contract import SYSTEM_HELPERS
    from .controlled_system_backend import ROOT
    from .mechanism_route_checks import compiler_bound_finding

    approval = finding['approvalArtifact']
    fragment = finding['fragment']
    helper = SYSTEM_HELPERS[binding['operation']]
    clang = binding['clang']
    if (approval.get('systemOperation') != binding['operation']
            or approval.get('privilegedCallableIdentifier') != helper
            or fragment.get('isVolatile') is not True or fragment.get('clobbers') != ['memory']
            or fragment.get('hasAsmGoto') or fragment.get('hasExternalControlFlow')
            or fragment.get('gotoLabels') or fragment.get('inputs') or fragment.get('outputs')
            or finding['sourceDigest'] != edit.before_file_digest
            or (finding['rewriteBeginOffset'], finding['rewriteEndOffset']) != (edit.begin_offset, edit.end_offset)
            or approved_replacement(finding) != replacement
            or _digest_bytes(Path(clang).read_bytes()) != binding['clangDigest']):
        raise ValueError('l2.interface.system-binding-mismatch')
    bound, snapshot = compiler_bound_finding(source, report, artifact.fragment_id)
    authority = _system_runtime_authority_checked(bound, snapshot['functions'], binding['frontendDigest'])
    if (bound != finding or not authority or not authority.complete
            or authority.to_dict() != approval['l2AuthoritySidecar']
            or not artifact.l2_authority_complete or authority.authority_identity != artifact.l2_authority_identity):
        raise ValueError('l2.interface.system-authority-mismatch')
    shape = scope(source, finding, clang)
    if shape != binding['scope']:
        raise ValueError('l2.interface.system-scope-mismatch')
    target_scope(target, shape['functionSymbol'], helper, clang, ROOT, shape.get('observerABI'))
    shell = _shell(approval['l2EffectProofFacts'], artifact, approval, fragment)
    return identity({'scope': shape['scopeIdentity'], 'shell': shell.to_dict(),
                     'authority': authority.authority_identity, 'helper': helper})


def enabled(request):
    return request.runtime_registry_template.get("validators", {}).get("L2", {}).get(
        "type") == VALIDATOR


def _automatic_catalog(config):
    """Discovery of a possible L1 observation is not a request to run it at L2."""
    from .l2_validator_resolution import L2BindingKind, provider_from_dict
    providers = config.get("providers")
    if providers == []:
        return True
    if (not isinstance(providers, list)
            or config.get("schemaVersion") != "riscv2x86.l2-requirement-driven-registry.v3"
            or config.get("executionProfile") != "rv64gc-user-to-x86_64-user"
            or config.get("providerSelectionUnit") != "fragment"
            or config.get("semanticProfileSource") != "translated-report"):
        return False
    # Only unscoped built-ins from automatic_batch_cli may yield to static replay.
    families = {
        "operand": {"automatic-l2-operand-v2", "automatic-l2-composite-operand-v1"},
        "effect": {"automatic-l2-scalar-effect-v2", "automatic-l2-control-flow-v1",
                   "automatic-l2-asm-goto-continuation-v1", "automatic-l2-atomic-rmw-v1",
                   "automatic-l2-memory-object-v1", "automatic-l2-fence-ordering-v1"},
    }
    seen = set()
    for raw in providers:
        if not isinstance(raw, dict):
            return False
        try:
            provider = provider_from_dict(raw)
        except (ValueError, TypeError, KeyError):
            return False
        name = provider.provider_id
        if (provider.binding_kind is not L2BindingKind.AUTOMATIC or name in seen
                or raw["fragmentIds"] or raw.get("semanticProfileIds")
                or not any(name in ids and provider.validator_type == f"automatic-l2-{kind}-differential"
                           and raw["configSchemaVersion"] == f"riscv2x86.auto-l2-{kind}-runner.v1"
                           for kind, ids in families.items())):
            return False
        seen.add(name)
    return True


def resolve_automatic(request, report_path):
    """Resolve from translated semantic profiles, before any provider runs."""
    from dataclasses import replace
    registry = request.runtime_registry_template
    validators = registry.get("validators", {})
    current = validators.get("L2", {})
    if ("riscv2x86_py.automatic_translation_command" not in request.translation_command
            or request.translation_artifacts or request.validation_unit != "program"
            or current.get("type") != "requirement-driven"
            or not _automatic_catalog(current.get("config", {}))
            or not report_path.is_file()):
        return request
    report = json.loads(report_path.read_bytes())
    active = [f for f in report["findings"] if f.get("translationOutcome") in EMITTED]
    if not active or any((f.get("approvalArtifact") or {}).get("l2PatternKind")
                         not in STATIC_PATTERNS
                         and not l2_fence_interface.candidate(f.get("approvalArtifact") or {})
                         for f in active):
        return request
    return replace(request, runtime_registry_template={
        **registry, "validators": {**validators, "L2": descriptor()}})


def _check_edit(manifest, attempts, edit, source_root, staging, report):
    """Reconstruct the edited file from source bytes and archived replacements."""
    before = (source_root / edit.relative_path).read_bytes()
    after = (staging / edit.relative_path).read_bytes()
    file_edits = sorted((row for row in manifest.edits if row.relative_path == edit.relative_path),
                        key=lambda row: row.begin_offset)
    parts = []
    end = 0
    for row in file_edits:
        candidate = attempts[row.attempt_artifact_id]
        if (row.begin_offset < end or row.end_offset > len(before)
                or row.finding_id != candidate.finding_id
                or row.candidate_replacement_digest != candidate.candidate_replacement_digest
                or row.source_slice_digest != _digest_bytes(before[row.begin_offset:row.end_offset])):
            raise ValueError("l2.interface.source-edit-binding-mismatch")
        from .local_gpr import prefix
        finding = report["findings"][int(candidate.finding_id.split(":", 2)[1])]
        gap = prefix(finding.get("fragment") or {}, finding.get("approvalArtifact") or {}, before, end, row.begin_offset)
        parts.extend((gap, candidate.candidate_replacement.encode("utf-8")))
        end = row.end_offset
    parts.append(before[end:])
    headers = tuple(sorted({header for row in file_edits for header in row.required_headers}))
    expected = _insert_headers(b"".join(parts), headers)
    if (edit.before_file_digest != _digest_bytes(before)
            or edit.after_file_digest != _digest_bytes(after)
            or expected != after):
        raise ValueError("l2.interface.materialized-edit-mismatch")


class ShellConflict(ValueError):
    pass


def _shell(raw, approved, approval, fragment):
    facts = dict(raw)
    if (facts.pop("factsIdentity", None) != identity(facts)
            or facts.get("schemaVersion") != L2_EFFECT_PROOF_SCHEMA
            or facts.get("fragmentId") != approved.fragment_id
            or facts.get("proofIdentity") != approved.proof_identity
            or facts.get("planIdentity") != approved.translation_plan_id
            or facts.get("constraintIdentity") != approved.constraint_id
            or facts.get("rendererContractIdentity") != approval.get("rendererContractIdentity")):
        raise ValueError("l2.interface.proof-binding-mismatch")
    shell = shell_relation_from_dict(facts.get("shellRelation"))
    if not shell.complete:
        raise ValueError("l2.interface.proof-incomplete")
    if (not shell.compiler_visibility_preserved or not shell.volatile_placement_preserved
            or not shell.cc_clobber_preserved or not shell.continuation_preserved
            or ("memory" in fragment.get("clobbers", []) and not shell.memory_clobber_preserved)):
        raise ShellConflict()
    return shell


def _time_interface(report_path, source, finding, artifact, replacement, edit):
    """Replay the compiler snapshot and CSR approval without executing a provider."""
    from .approved_replacement import approved_replacement
    from .mechanism_route_checks import preparation_inputs
    from .time_trace_runner import load_finding
    from .semantic_content import semantic_identity

    bound, scope = preparation_inputs(source, report_path, artifact.fragment_id, family='time')
    checked, approved_scope, trace = load_finding(report_path, artifact)
    approval = finding['approvalArtifact']
    if (bound != finding or checked != finding or scope != approved_scope
            or finding['sourceDigest'] != edit.before_file_digest
            or (finding['rewriteBeginOffset'], finding['rewriteEndOffset']) !=
               (edit.begin_offset, edit.end_offset)
            or approval.get('proofStatus') != 'approved'
            or approval.get('shellSemanticsPreserved') is not True
            or approval.get('architectureSemanticsPreserved') is not True
            or approved_replacement(finding) != replacement
            or trace != approval['proofPayload']['backendContract']['timeContract']):
        raise ValueError('l2.interface.time-binding-mismatch')
    _shell(approval['l2EffectProofFacts'], artifact, approval, finding['fragment'])
    return semantic_identity(approval['proofPayload']['shellProof'])


def factory(config):
    system = config.get('systemInterface')
    if 'systemInterface' in config and (not isinstance(system, dict) or set(system) != set(_SYSTEM_FIELDS)):
        raise ValueError('l2.interface.invalid-system-config')
    if set(config) - {'systemInterface'} != set(descriptor()["config"]):
        raise ValueError("l2.interface.invalid-config")

    def validate(*, level, translation_artifact, **context):
        if level is not ValidationLevel.L2:
            raise ValueError("l2.interface.invalid-level")
        work = Path(config["workDirectory"])
        report_path = Path(config["reportPath"])
        source_root = Path(config["sourceRoot"])
        report_bytes = report_path.read_bytes()
        report = json.loads(report_bytes)
        archive = load_translation_attempt_archive(config["archivePath"])
        attempts = {item.artifact_id: item for item in archive.attempts}
        attempt = attempts[config["attemptId"]]
        index = int(attempt.finding_id.split(":", 2)[1])
        finding = report["findings"][index]
        requirement = requirements(report)["requirements"][index]
        manifest = load_candidate_artifact_manifest(work / "candidate-artifact-manifest.json")
        edits = [row for row in manifest.edits if row.attempt_artifact_id == attempt.artifact_id]
        approval = finding.get("approvalArtifact") or {}
        status = ValidationStatus.INCONCLUSIVE
        reasons = []
        shell_identity = ""
        fragment = finding.get("fragment") or {}
        facts_raw = approval.get("l2EffectProofFacts")
        try:
            if (requirement["findingId"] != config["findingId"]
                    or attempt.finding_id != requirement["findingId"]
                    or requirement["fragmentId"] != translation_artifact.fragment_id
                    or manifest.attempt_archive_id != archive.archive_id
                    or manifest.translated_report_digest != _digest_bytes(report_bytes)
                    or len(edits) != 1):
                raise ValueError("l2.interface.subject-binding-mismatch")
            _check_edit(manifest, attempts, edits[0], source_root, work / "candidate-staging", report)
            diagnostic = approval.get("interfaceDiagnostic")
            if isinstance(diagnostic, str) and diagnostic.startswith("l2.interface."):
                raise ValueError(diagnostic)
            if "compilerInterfaceDraft" in approval:
                raise ValueError("l2.interface.unfinalized-contract")
            time_csr = (approval.get('artifactVersion') == 'phase6-csr-runtime-v1'
                        and (approval.get('proofPayload', {}).get('backendContract') or {}).get('timeContract') is not None)
            if (system is not None) != ('systemOperation' in approval):
                raise ValueError('l2.interface.system-binding-required')
            if system is not None or time_csr or approval.get("shellSemanticsPreserved") is not None:
                from .translate import _approval_digest
                from .l2_semantic_profile import profile_from_finding
                profile = profile_from_finding(finding) if finding.get("l2SemanticProfile") else None
                approved = translation_artifact_from_approval(attempt, approval, profile)
                if approved != translation_artifact:
                    raise ValueError("l2.interface.approval-binding-mismatch")
                fragment = finding["fragment"]
                source_text = finding["rawSourceText"]
                if edits[0].source_slice_digest != _digest_bytes(source_text.encode("utf-8")):
                    raise ValueError("l2.interface.source-slice-binding-mismatch")
                # CSR uses a structured replacement digest checked by its own replay.
                if not time_csr:
                    if not approval.get("sourceSliceDigest") or not approval.get("replacementDigest"):
                        raise ValueError("l2.interface.approved-source-or-replacement-unavailable")
                    if approval["sourceSliceDigest"] != _approval_digest(source_text):
                        raise ValueError("l2.interface.source-slice-binding-mismatch")
                    if approval["replacementDigest"] != _approval_digest(attempt.candidate_replacement):
                        raise ValueError("l2.interface.replacement-binding-mismatch")
            from . import immutable_sync as sync
            if system is not None:
                shell_identity = _system_interface(system, report_path, source_root / edits[0].relative_path,
                    work / 'candidate-staging' / edits[0].relative_path, finding, approved,
                    attempt.candidate_replacement, edits[0])
                status = ValidationStatus.VERIFIED
            elif time_csr:
                shell_identity = _time_interface(report_path, source_root / edits[0].relative_path,
                    finding, approved, attempt.candidate_replacement, edits[0])
                status = ValidationStatus.VERIFIED
            elif approval.get("artifactVersion") == sync.VERSION:
                sync.check(approval, attempt.candidate_replacement)
                scope = approval["orderingProofScope"]
                if (fragment.get("isVolatile") is not True or fragment.get("gotoLabels")
                        or fragment.get("hasAsmGoto") or fragment.get("hasExternalControlFlow")
                        or fragment.get("clobbers") != ["memory"] or fragment.get("inputs") or fragment.get("outputs")
                        or bytes.fromhex(finding["machineCodeHex"]) != sync.CODE
                        or scope["fragmentId"] != fragment["id"] or scope["sourceDigest"] != finding["sourceDigest"]
                        or approval.get("shellSemanticsPreserved") is not True):
                    raise ValueError("l2.interface.immutable-shell-mismatch")
                shell_identity = identity(approval["proofPayload"])
                status = ValidationStatus.VERIFIED
            elif approval.get("shellSemanticsPreserved") is False:
                status = ValidationStatus.FAILED
                reasons.append("l2.interface.shell-not-preserved")
            elif l2_fence_interface.candidate(approval):
                if approval.get("shellSemanticsPreserved") is not True or not facts_raw:
                    raise ValueError("l2.interface.fence-proof-missing")
                _shell(facts_raw, approved, approval, fragment)
                from .closed_program import CONTRACT
                plan = context.get('validation_plan')
                if getattr(plan, 'experiment_contract_id', None) == CONTRACT:
                    shell_identity = l2_fence_interface.replay_closed(
                        finding, source_root / edits[0].relative_path, report_path, work,
                        edits[0], attempt.candidate_replacement, plan,
                        dict(source=context['source_program_artifact'],
                             target=context['target_program_artifact']))
                else:
                    if approval.get('orderingProofScope'):
                        raise ValueError('l2.interface.fence-unexpected-scope')
                    if (not approved.l2_authority_complete or not approved.l2_authority_identity
                            or approved.l2_authority_identity !=
                            (approval.get("l2AuthoritySidecar") or {}).get("authorityIdentity")):
                        raise ValueError("l2.interface.fence-artifact-authority")
                    shell_identity = l2_fence_interface.replay(
                        finding, source_root / edits[0].relative_path, report_path,
                        edits[0], attempt.candidate_replacement)
                status = ValidationStatus.VERIFIED
            elif (approval.get("compilerInterfaceContract") is not None
                  or approval.get("l2PatternKind") in STATIC_PATTERNS):
                from .l2_static_contract import replay
                if not approval.get("compilerInterfaceContract"):
                    raise ValueError("l2.interface.typed-contract-unavailable")
                if (finding.get("rewriteBeginOffset"), finding.get("rewriteEndOffset")) != (
                        edits[0].begin_offset, edits[0].end_offset):
                    raise ValueError("l2.interface.source-range-mismatch")
                if finding.get("sourceDigest") != edits[0].before_file_digest:
                    raise ValueError("l2.interface.source-file-mismatch")
                if not facts_raw:
                    raise ValueError("l2.interface.proof-unavailable")
                if approval.get("atomicBuiltinCompilerBarrierShell") is True:
                    from .atomic_builtin_shell import validate_atomic_builtin_shell
                    validate_atomic_builtin_shell(fragment, approval, attempt.candidate_replacement)
                if fragment.get("hasAsmGoto") or fragment.get("gotoLabels"):
                    from .l2_asm_goto import validate_asm_goto_proof_facts
                    validate_asm_goto_proof_facts(approval.get("l2AsmGotoProofFacts"), fragment, approval)
                shell = _shell(facts_raw, approved, approval, fragment)
                shell_identity = replay(fragment, approval, edits[0].before_file_digest, shell,
                                        replacement=attempt.candidate_replacement)
                status = ValidationStatus.VERIFIED
            elif approval.get("shellSemanticsPreserved") is not True or not facts_raw:
                reasons.append("l2.interface.proof-unavailable")
            else:
                shell_identity = identity(_shell(facts_raw, approved, approval, fragment).to_dict())
                status = ValidationStatus.VERIFIED
        except ShellConflict:
            status = ValidationStatus.FAILED
            reasons.append("l2.interface.shell-relation-conflict")
        except (KeyError, TypeError, ValueError, OSError, AttributeError, IndexError, subprocess.SubprocessError) as exc:
            reasons.append(str(exc) if str(exc).startswith("l2.interface.")
                           else "l2.interface.evidence-invalid")
        body = {
            "schemaVersion": RESULT,
            "fragmentId": requirement["fragmentId"],
            "findingId": attempt.finding_id,
            "attemptId": attempt.artifact_id,
            "requirementIdentity": requirement["requirementIdentity"],
            "checks": [{"property": name, "status": status.value}
                       for name in requirement["requiredChecks"]],
            "status": status.value,
            "scope": "compiler-and-c-interface",
            "reasonCodes": reasons,
            "candidateManifestId": manifest.manifest_id,
            "shellRelationIdentity": shell_identity,
        }
        return ValidationLayerResult(level, status, identity(body), json.dumps(body, sort_keys=True))

    return validate


def audit_checks(result, requirements):
    """Count static interface properties independently of runtime providers."""
    from collections import Counter
    counts = Counter()
    seen = set()
    for row in requirements:
        try:
            fid = row["findingId"]
            names = row["requiredChecks"]
            if (fid in seen or not fid or not row["fragmentId"]
                    or identity({k: v for k, v in row.items() if k != "requirementIdentity"})
                    != row["requirementIdentity"]):
                raise ValueError("invalid requirement")
            seen.add(fid)
            if row["disposition"] == "not_applicable" and names == []:
                counts["not_applicable"] += 1
                continue
            if (row["disposition"] != "required" or not isinstance(names, list)
                    or "compiler_visibility" not in names or len(names) != len(set(names))):
                raise ValueError("invalid checks")
            counts["required"] += len(names)
            counts["requiredFragments"] += 1
            attempt, = [a for a in result["attempts"] if a["findingId"] == fid]
            layers = (attempt.get("validation") or {}).get("layers", [])
            matches = [layer for layer in layers if layer["level"] == "L2"]
            if not matches:
                counts["not_run"] += len(names)
                continue
            layer, = matches
            body = json.loads(layer["detail"])
            status = layer["status"]
            if (body["schemaVersion"] != RESULT or body["scope"] != "compiler-and-c-interface"
                    or identity(body) != layer["evidenceIdentity"]
                    or any(body[k] != row[k] for k in ("fragmentId", "findingId", "requirementIdentity"))
                    or not body["attemptId"] or body["attemptId"] != attempt["attemptArtifactId"]
                    or not body["candidateManifestId"] or body["candidateManifestId"] != result["candidateManifestId"]
                    or status not in {"verified", "failed", "inconclusive"} or body["status"] != status
                    or (status == "verified" and "contractIdentity" in row
                        and body["shellRelationIdentity"] != row["contractIdentity"])
                    or (status == "verified" and (not body["shellRelationIdentity"] or body["reasonCodes"]))
                    or body["checks"] != [{"property": name, "status": status} for name in names]):
                raise ValueError("interface evidence mismatch")
            counts[status] += len(names)
            counts["resultFragments"] += 1
        except (TypeError, ValueError, KeyError, AttributeError):
            counts["invalid"] += 1
    return counts
