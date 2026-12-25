"""One-command target-aware frontend/backend translation used by auto runs."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import json
from hashlib import sha256
from .validation_timing import timed

from .l2_eligibility import classify_l2_requirements
from .l3_intent_requirements import classify_l3_requirements
from .automatic_batch_cli import inspect_entry_points
from .automatic_l2_authority import materialize_automatic_l2_authority
from .schema import load_report
from .translation_attempt import terminal_attempt_from_finding, save_translation_attempt_archive
from .translation_attempt import load_translation_attempt_archive
from .requirement_staging import atomic_json, write_requirement_staging, write_requirement_failure
from .privileged_environment import (
    EnvironmentRelationKind,
    PrivilegedEnvironmentError,
    load_privileged_environment_manifest,
    validate_privileged_environment_pipeline_authority,
)
from .instruction_stream_sync_contracts import load_instruction_stream_sync_registry
from .csr_environment_contract import load_csr_environment_contract
from .atomic_authority import COMPILER_FRAGMENT_AUTHORITY_SCHEMA
from .compiler_fragment_closure import close_compiler_fragment_candidate, CompilerOperandClosureError
from .compiler_expression_evaluation import close_expression_evaluation
from .compiler_expression import bind_expression_operands, CompilerExpressionError
from .translation_preflight import write_preflight_failure, PreflightToolFailure
from .l2_fragment_execution import resolve_compiler_fragment_candidate


def _identity(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return "sha256:" + sha256(encoded).hexdigest()


def _inject_atomic_authority(raw_report: Path, source: Path, sidecar: Path) -> None:
    """Bind content-addressed atomic authority to its exact frontend fragment."""
    report = json.loads(raw_report.read_text(encoding="utf-8"))
    binding = json.loads(sidecar.read_text(encoding="utf-8"))
    digest = "sha256:" + sha256(source.read_bytes()).hexdigest()
    required = {"schemaVersion", "sourceDigest", "bundles", "manifestIdentity"}
    if (not isinstance(binding, dict) or set(binding) != required or
            binding["schemaVersion"] != "riscv2x86.atomic-authority-binding.v1" or
            binding["sourceDigest"] != digest or
            binding["manifestIdentity"] != _identity({
                key: value for key, value in binding.items() if key != "manifestIdentity"
            }) or not isinstance(binding["bundles"], list)):
        raise ValueError("atomic authority binding is stale or malformed")
    bundles = {}
    for bundle in binding["bundles"]:
        if not isinstance(bundle, dict) or not isinstance(bundle.get("fragmentId"), str):
            raise ValueError("atomic authority bundle is malformed")
        fragment_id = bundle["fragmentId"]
        if fragment_id in bundles:
            raise ValueError("duplicate atomic authority fragment binding")
        bundles[fragment_id] = bundle
    findings = report if isinstance(report, list) else report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("frontend report has no findings")
    seen = set()
    for finding in findings:
        fragment = finding.get("fragment") if isinstance(finding, dict) else None
        fragment_id = fragment.get("fragmentId") if isinstance(fragment, dict) else None
        if fragment_id in bundles:
            fragment["atomicAuthorityBundle"] = bundles[fragment_id]
            finding["sourceDigest"] = digest
            seen.add(fragment_id)
    if seen != set(bundles):
        raise ValueError("atomic authority references a nonexistent frontend fragment")
    raw_report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")


def compiler_authority_report(report, source, functions, *, source_bytes=None):
    """Shared original compiler join over owned input; no compiler invocation."""
    from copy import deepcopy
    report = deepcopy(report)
    source_bytes = source.read_bytes() if source_bytes is None else source_bytes
    findings = report if isinstance(report, list) else report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("frontend report has no findings")
    joins = []
    for finding in findings:
        fragment = finding.get("fragment") if isinstance(finding, dict) else None
        if not isinstance(fragment, dict):
            continue
        fragment_id = str(fragment.get("fragmentId") or fragment.get("id") or "")
        matches = []
        for function in functions:
            boundary = function.get("l2OperandBoundary", {})
            candidates = boundary.get("fragmentCandidates", [])
            candidate, reason = resolve_compiler_fragment_candidate(
                fragment, candidates, function)
            if "AMBIGUOUS" in reason:
                raise ValueError(reason + ": " + fragment_id)
            if candidate is not None:
                matches.append((function, candidate))
        if len(matches) > 1:
            raise ValueError("compiler fragment authority binding is ambiguous: " + fragment_id)
        if not matches:
            record = {"fragmentId": fragment_id, "disposition": "missing",
                      "reasonCode": "L2_FRAGMENT_CANDIDATE_IDENTITY_NOT_FOUND"}
            fragment["compilerFragmentJoin"] = record
            joins.append(record)
            continue
        function, candidate = matches[0]
        if candidate.get("compilerExpressionFacts") is not None:
            try:
                fragment["compilerExpressionJoin"] = bind_expression_operands(
                    candidate, fragment, source_digest=str(function["sourceDigest"]),
                    function_identity=str(function["functionId"]))
            except CompilerExpressionError as exc:
                fragment["compilerExpressionJoin"] = {
                    "schemaVersion": "riscv2x86.compiler-expression-join-decision.v1",
                    "fragmentId": fragment_id, "complete": False,
                    "reasonCode": exc.reason_code, "detail": str(exc),
                    "expressionFacts": candidate["compilerExpressionFacts"]}
            try:
                fragment["compilerExpressionEvaluation"] = close_expression_evaluation(
                    candidate, fragment, source_digest=str(function["sourceDigest"]),
                    function_identity=str(function["functionId"]))
            except CompilerExpressionError as exc:
                fragment["compilerExpressionEvaluation"] = {
                    "schemaVersion": "riscv2x86.compiler-evaluation-decision.v1",
                    "fragmentId": fragment_id, "complete": False,
                    "failureStage": "expression_evaluation_closure",
                    "reasonCode": exc.reason_code, "detail": str(exc)}
        try:
            closed = close_compiler_fragment_candidate(
                candidate, fragment, source_digest=str(function["sourceDigest"]),
                function_identity=str(function["functionId"]))
        except ValueError as exc:
            if isinstance(exc, CompilerOperandClosureError):
                if not exc.incomplete:
                    raise
            elif candidate.get("compilerStructureComplete") is True:
                raise
            record = {"fragmentId": fragment_id, "disposition": "rejected",
                      "reasonCode": getattr(exc, "reason_code", "COMPILER_FRAGMENT_CLOSURE_REJECTED"),
                      "detail": str(exc), "failureStage": getattr(exc,"failure_stage","compiler_fragment_closure"),
                      "diagnostics": getattr(exc, "diagnostics", {})}
            fragment["compilerFragmentJoin"] = record
            joins.append(record)
            continue
        payload = {
            "schemaVersion": COMPILER_FRAGMENT_AUTHORITY_SCHEMA,
            "sourceDigest": function["sourceDigest"], "fragmentId": fragment_id,
            "targetTriple": "riscv64-linux-gnu", "functionIdentity": function["functionId"],
            "fragmentBindingKey": candidate["fragmentBindingKey"], "candidate": closed,
            "memoryObjectBindings": function["l2OperandBoundary"].get("memoryObjectBindings", {}),
        }
        typed = {}
        for index, operand in enumerate(fragment.get("outputs", []) + fragment.get("inputs", [])):
            raw_type = operand.get("compilerType")
            if isinstance(raw_type, dict) and raw_type:
                typed[str(index)] = {"operandIndex": index,
                    "valueNodeIdentity": closed["operandBindings"][index]["valueNodeIdentity"],
                    "compilerType": raw_type}
        from .memory_address_projection import declared_local_object_binding
        objects = dict(payload["memoryObjectBindings"])
        local_ids = function["l2OperandBoundary"].get("plainLocalDeclarationIds", ())
        for index, operand in enumerate(fragment.get("outputs", [])):
            if operand.get("constraint") != "+A" or str(index) not in typed:
                continue
            binding = closed["operandBindings"][index]
            declaration = binding["declarationIdentity"]
            if declaration not in local_ids or declaration in objects:
                continue
            try:
                objects[declaration] = declared_local_object_binding(
                    closed, binding, typed[str(index)], payload["sourceDigest"])
            except ValueError:
                continue
        payload["memoryObjectBindings"] = objects
        if typed:
            payload["schemaVersion"] = "riscv2x86.compiler-fragment-authority.v2"
            payload["compilerTypeBindings"] = typed
        # New frontends export an AST token range independently of replacement.
        # Legacy artifacts retain their old exact-range contract; no migration by guess.
        if "astBeginOffset" in fragment or "astEndOffset" in fragment:
            from .fragment_source_range import bind_fragment_source_range, FragmentRangeError, AUTHORITY_SCHEMA
            try:
                payload["sourceRangeBinding"] = bind_fragment_source_range(
                    fragment, candidate["fragmentBindingKey"], source_bytes)
            except FragmentRangeError as exc:
                record = {"fragmentId": fragment_id, "disposition": "rejected",
                    "reasonCode": exc.reason_code, "detail": str(exc),
                    "failureStage": exc.failure_stage, "diagnostics": exc.diagnostics}
                fragment["compilerFragmentJoin"] = record
                joins.append(record)
                continue
            payload["schemaVersion"] = AUTHORITY_SCHEMA
            payload.setdefault("compilerTypeBindings", {})
        if "rvcInspection" in finding:
            payload["rvcInspection"] = finding["rvcInspection"]
        payload["authorityIdentity"] = _identity(payload)
        fragment["compilerFragmentAuthority"] = payload
        matches=[fn for fn in functions if fn.get("name")==fragment.get("enclosingFunction")]
        if len(matches)==1 and matches[0].get("compilerTimeReturnScope"):
            fragment["compilerTimeReturnScope"]=matches[0]["compilerTimeReturnScope"]
        fragment["compilerFragmentBinding"] = {
            "candidateIdentity": candidate["candidateIdentity"]}
        finding["sourceDigest"] = payload["sourceDigest"]
        record = {"fragmentId": fragment_id, "disposition": "matched",
                  "candidateIdentity": candidate["candidateIdentity"],
                  "closureIdentity": closed["closureIdentity"]}
        fragment["compilerFragmentJoin"] = record
        joins.append(record)
    return report, joins


def translation_functions(source, flags, project_contract=None):
    """Export compiler facts for translation independent of L1 harness eligibility."""
    if project_contract is not None:
        # Project-owned acquisition has its own dependency and compiler contract.
        return inspect_entry_points(source, project_contract=project_contract)[1]
    return inspect_entry_points(source, inspection_flags=tuple(flags), translation_only=True)[1]


def bind_source_identity(report, source, data):
    """A verified file/slice identity never supplies a missing compiler join."""
    digest = "sha256:" + sha256(data).hexdigest()
    for finding in report if isinstance(report, list) else report["findings"]:
        fragment = finding.get("fragment") or {}
        files = [name for name in (fragment.get("fileName"), finding.get("fileName"),
                                   finding.get("file")) if name]
        if not files or any(Path(name).resolve() != source.resolve() for name in files):
            continue
        start, end = finding.get("rewriteBeginOffset"), finding.get("rewriteEndOffset")
        text = finding.get("rawSourceText")
        if not (type(start) is int and type(end) is int and 0 <= start < end <= len(data)
                and isinstance(text, str) and data[start:end] == text.encode("utf-8")):
            continue
        if finding.get("sourceDigest") and finding["sourceDigest"] != digest:
            raise ValueError("compiler.source-digest-mismatch")
        finding["sourceDigest"] = digest


def _inject_compiler_fragment_authority(raw_report, source, functions, *, source_bytes=None):
    raw = json.loads(raw_report.read_text(encoding="utf-8"))
    if source_bytes is not None:
        if source.read_bytes() != source_bytes:
            raise ValueError("compiler.source-changed")
        bind_source_identity(raw, source, source_bytes)
    report, joins = compiler_authority_report(raw, source, functions, source_bytes=source_bytes)
    atomic_json(raw_report.with_name('compiler-fragment-joins.json'), {
        'schemaVersion': 'riscv2x86.compiler-fragment-joins.v1', 'joins': joins})
    atomic_json(raw_report, report)


def _inject_csr_authority(raw_report: Path, source: Path, sidecar: Path) -> None:
    """Bind frontend CSR/operand facts to the exact source and fragments."""
    report = json.loads(raw_report.read_text(encoding="utf-8"))
    binding = json.loads(sidecar.read_text(encoding="utf-8"))
    digest = "sha256:" + sha256(source.read_bytes()).hexdigest()
    required = {"schemaVersion", "sourceDigest", "bundles", "manifestIdentity"}
    if (not isinstance(binding, dict) or set(binding) != required or
            binding["schemaVersion"] != "riscv2x86.csr-authority-binding.v1" or
            binding["sourceDigest"] != digest or
            binding["manifestIdentity"] != _identity({
                key: value for key, value in binding.items() if key != "manifestIdentity"
            }) or not isinstance(binding["bundles"], list)):
        raise ValueError("CSR authority binding is stale or malformed")
    bundles = {}
    for bundle in binding["bundles"]:
        if not isinstance(bundle, dict) or not isinstance(bundle.get("fragmentId"), str):
            raise ValueError("CSR authority bundle is malformed")
        if bundle["fragmentId"] in bundles:
            raise ValueError("duplicate CSR authority fragment binding")
        bundles[bundle["fragmentId"]] = bundle
    findings = report if isinstance(report, list) else report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("frontend report has no findings")
    seen = set()
    for finding in findings:
        fragment = finding.get("fragment") if isinstance(finding, dict) else None
        fragment_id = fragment.get("fragmentId") if isinstance(fragment, dict) else None
        if fragment_id in bundles:
            fragment["csrAuthorityBundle"] = bundles[fragment_id]
            finding["sourceDigest"] = digest
            seen.add(fragment_id)
    if seen != set(bundles):
        raise ValueError("CSR authority references a nonexistent frontend fragment")
    raw_report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                          encoding="utf-8")


@timed('translation.command')
def prepare_l2_authority(translated, compiler_functions, frontend, *, closed_program):
    # The compiler interface validator consumes the approved edit and shell proof.
    # Runtime harness authority belongs to other evaluation contracts.
    if closed_program:
        from .closed_program import approved_findings
        findings = translated["findings"]
        if (len(findings) == 1 and findings[0].get("translationOutcome") == "emitted"
                and approved_findings(findings)):
            return
    materialize_automatic_l2_authority(
        translated, tuple(item for item in compiler_functions if isinstance(item, dict)), frontend)


def main() -> int:
    parser = argparse.ArgumentParser("riscv2x86-automatic-translation")
    parser.add_argument("--frontend", required=True)
    parser.add_argument("--discover-l3", action="store_true")
    parser.add_argument("--immutable-driver")
    parser.add_argument("--closed-program", action="store_true")
    parser.add_argument("--inspection-sysroot")
    parser.add_argument("--source", required=True)
    parser.add_argument("--source-root", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--validation-plan")
    parser.add_argument("--project-build-contract", help="explicit context-bound source/target build recipes")
    parser.add_argument("--allow-functional-fallbacks", action="store_true")
    parser.add_argument("--atomic-authority-sidecar")
    parser.add_argument("--csr-authority-sidecar")
    parser.add_argument("--csr-target-build-contract", choices=("automatic-gcc-separate-tu-no-lto-v1",))
    parser.add_argument("--csr-execution-binding", nargs=2, metavar=("PATH", "DIGEST"))
    parser.add_argument("--csr-architecture-profile")
    parser.add_argument("--csr-architecture-template")
    parser.add_argument("--csr-environment-contract")
    parser.add_argument("--privileged-environment-sidecar")
    parser.add_argument("--instruction-stream-sync-registry")
    parser.add_argument("--l3-intent-producer", help="explicit reviewed source-bound semantic producer manifest")
    args = parser.parse_args()
    report = Path(args.report).resolve(); report.parent.mkdir(parents=True, exist_ok=True)
    def preflight_failure(stage, exc, reason="evaluation.translation-preflight-failed", code=2):
        command = [sys.executable, "-m", "riscv2x86_py.automatic_translation_command", *sys.argv[1:]]
        write_preflight_failure(report, args.source, command, stage=stage,
                                reason_code=reason, exc=exc, returncode=code)
        print(stage + ": " + str(exc), file=sys.stderr)
        return code

    if any(Path(str(report) + suffix).exists() for suffix in (
            "", ".attempts.json", ".requirement-staging.json", ".requirement-failure.json",
            ".l2-requirements.json", ".l3-requirements.json", ".l3-intent-production.json", ".l3-discovery.json", ".preflight.json",
            ".pipeline-failure.json", ".backend-failure.json")):
        if Path(str(report) + ".preflight.json").exists():
            print("Preflight artifact already exists; use a fresh work directory", file=sys.stderr)
            return 2
        return preflight_failure("output_freshness", FileExistsError(
            "Translation output already exists; use a fresh work directory"))
    raw = report.with_name("raw_report.json")
    if any(report.with_name(name).exists() for name in (
            "raw_report.json", "frontend-report.json", "compiler-candidates.json",
            "compiler-fragment-joins.json")):
        return preflight_failure("output_freshness", FileExistsError(
            "Compiler input artifacts already exist; use a fresh work directory"))

    project_contract=None; project_acquisition=None
    if args.project_build_contract:
        try:
            from .project_build_contract import load as load_project
            from .compiler_call_dependencies import acquire
            project_contract=load_project(args.project_build_contract,source=args.source)
            context=project_contract['sourceContext']
            from .project_compiler_compatibility import acquire as acquire_compatibility
            project_compatibility=acquire_compatibility(project_contract)
            atomic_json(report.with_name('project-compiler-compatibility.json'),project_compatibility)
            if project_compatibility['integerDataModelMatched'] is not True:
                raise ValueError('PROJECT_INTEGER_DATA_MODEL_MISMATCH')
            if project_compatibility['sourcePreprocessingMatched'] is not True:
                raise ValueError('PROJECT_COMPILER_PREPROCESSING_MISMATCH')
            project_acquisition=acquire(args.source,clang=project_contract['inspectionCompiler'],
                target='riscv64',compile_args=context['inspectionArguments'],
                working_directory=context['workingDirectory'],include_type_facts=True)
            front_flags=['--target=riscv64-linux-gnu',*context['inspectionArguments']]
            front_cwd=context['workingDirectory']
            from .project_build_contract import resolve_tool
            args.frontend=resolve_tool(args.frontend)
            atomic_json(report.with_name('project-source-inventory.json'),project_acquisition)
        except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc:
            return preflight_failure('project_context_acquisition',exc,'evaluation.project-context-invalid')
    else:
        try:
            sysroot_result = subprocess.run(("riscv64-linux-gnu-gcc", "-print-sysroot"),
                                            text=True, capture_output=True, check=False)
        except OSError as exc:
            return preflight_failure("sysroot_inspection", exc)
        if sysroot_result.returncode:
            return preflight_failure("sysroot_inspection", PreflightToolFailure(sysroot_result))
        sysroot = sysroot_result.stdout.strip()
        if sysroot == "/" and Path("/usr/riscv64-linux-gnu/include").is_dir():
            sysroot = "/usr/riscv64-linux-gnu"
        front_flags=['--target=riscv64-linux-gnu','--sysroot='+sysroot,
                     '-std=gnu11','-march=rv64gc','-mabi=lp64d']
        front_cwd=None
    try:
        source_snapshot = Path(args.source).read_bytes()
        front_command=(args.frontend,'--analysis-only','-o',str(report.with_name('dummy')),
            '--src-root',str(Path(args.source_root).resolve()),'--report-json',str(raw),
            str(Path(args.source).resolve()),'--',*front_flags)
        front_kwargs={'text':True,'capture_output':True,'check':False}
        if front_cwd is not None:front_kwargs['cwd']=front_cwd
        from .rvc_interface import analysis_view, restore
        with analysis_view(args.source, project_contract is None) as (extra, inspection):
            front=subprocess.run((*front_command, *extra),**front_kwargs)
        if project_acquisition is not None:
            from .compiler_call_dependencies import validate as validate_dependencies
            validate_dependencies(project_acquisition['dependencyManifest'])
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        return preflight_failure('frontend_execution',exc)
    (report.parent / "frontend.stdout").write_text(front.stdout, encoding="utf-8")
    (report.parent / "frontend.stderr").write_text(front.stderr, encoding="utf-8")
    if front.returncode or not raw.is_file():
        # Nonzero frontend is a failed command; do not infer source validity by stderr text.
        return preflight_failure("frontend_execution", PreflightToolFailure(front),
                                 "evaluation.translation-frontend-crashed" if front.returncode < 0
                                 else "evaluation.translation-frontend-failed",
                                 front.returncode if front.returncode > 0 else 2)
    from .frontend_report_admission import validate_frontend_report
    try:
        validate_frontend_report(raw, require_current=True)
        if inspection is not None:
            restore(raw, inspection, source_snapshot)
            validate_frontend_report(raw, require_current=True)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        return preflight_failure("frontend_report_admission", exc,
                                 "evaluation.translation-frontend-report-rejected")
    preflight_stage = "compiler_inspection"
    try:
        # Preserve both independent compiler inputs before any enrichment.
        atomic_json(raw.with_name("frontend-report.json"),
                    json.loads(raw.read_text(encoding="utf-8")))
        compiler_functions = translation_functions(Path(args.source).resolve(), front_flags, project_contract)
        if Path(args.source).read_bytes() != source_snapshot:
            raise ValueError("compiler.source-changed")
        snapshot = {
            "schemaVersion": "riscv2x86.compiler-candidates.v1",
            "sourceDigest": "sha256:" + sha256(source_snapshot).hexdigest(),
            "frontendReportIdentity": _identity(json.loads(raw.read_text(encoding="utf-8"))),
            "functions": list(compiler_functions),
        }
        if project_contract is not None:
            snapshot['schemaVersion']='riscv2x86.compiler-candidates.v2'
            snapshot['projectBuildContract']=project_contract
            snapshot['dependencyManifest']=project_acquisition['dependencyManifest']
            snapshot['projectCompilerCompatibility']=project_compatibility
            snapshot['functionTypeInventory']=project_acquisition['functionTypeInventory']
        snapshot["manifestIdentity"] = _identity(snapshot)
        atomic_json(raw.with_name("compiler-candidates.json"), snapshot)
        preflight_stage = "compiler_fragment_closure"
        _inject_compiler_fragment_authority(raw, Path(args.source).resolve(),
                                            compiler_functions, source_bytes=(
                                                source_snapshot if project_contract is None else None))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        reason=getattr(exc, "reason_code", "evaluation.translation-compiler-authority-invalid")
        if project_contract is not None and preflight_stage=='compiler_inspection' and isinstance(exc,ValueError):
            reason='evaluation.project-entry-inspection-or-call-contract-required'
        return preflight_failure(preflight_stage, exc,reason)
    if args.atomic_authority_sidecar:
        try:
            _inject_atomic_authority(raw, Path(args.source).resolve(),
                                     Path(args.atomic_authority_sidecar).resolve())
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return preflight_failure("atomic_authority_binding", exc)
    if args.csr_architecture_template:
        try:
            if args.csr_architecture_profile:raise ValueError("CSR_ARCH_TEMPLATE_PROFILE_CONFLICT")
            from .csr_architecture_profile import materialize_template
            template=json.loads(Path(args.csr_architecture_template).read_text())
            registry=materialize_template(template,json.loads(raw.read_text()),source=args.source)
            materialized=raw.with_name("csr-architecture.materialized.json")
            atomic_json(materialized,registry)
            args.csr_architecture_profile=str(materialized)
        except (OSError,ValueError,KeyError,TypeError) as exc:
            return preflight_failure("csr_architecture_materialization",exc)
    if args.csr_architecture_profile:
        try:
            from .csr_architecture_profile import load_profile, profiles_from_payload
            profile = load_profile(args.csr_architecture_profile, source=args.source)
            raw_value = json.loads(raw.read_text())
            findings = raw_value if isinstance(raw_value, list) else raw_value.get("findings", [])
            ids = {item.get("fragment", {}).get("fragmentId") or item.get("fragment", {}).get("id") for item in findings}
            if set(profiles_from_payload(profile))-ids:
                raise ValueError("CSR_ARCH_PROFILE_FRAGMENT_MISMATCH")
        except (OSError, ValueError, KeyError) as exc:
            return preflight_failure("csr_architecture_binding", exc)
    if args.csr_authority_sidecar:
        try:
            _inject_csr_authority(raw, Path(args.source).resolve(),
                                  Path(args.csr_authority_sidecar).resolve())
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return preflight_failure("csr_authority_binding", exc)
    csr_environment = None
    sync_registry = None
    if args.csr_environment_contract:
        try:
            csr_environment = load_csr_environment_contract(
                args.csr_environment_contract, source=args.source,
            )
            raw_value = json.loads(raw.read_text(encoding="utf-8"))
            raw_findings = (raw_value if isinstance(raw_value, list)
                            else raw_value.get("findings", []))
            fragment_ids = {
                str(item.get("fragment", {}).get("fragmentId") or
                    item.get("fragment", {}).get("id"))
                for item in raw_findings if isinstance(item, dict)
            }
            if csr_environment.fragment_id not in fragment_ids:
                raise ValueError("CSR environment contract references a nonexistent frontend fragment")
            if (csr_environment.relation_kind == "functional-monotonic-observation"
                    and not args.allow_functional_fallbacks):
                raise ValueError("functional CSR relation requires --allow-functional-fallbacks")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return preflight_failure("csr_environment_binding", exc)
    backend = [sys.executable, "-m", "riscv2x86_py.cli", "--in", str(raw),
               "--out", str(report), "--xlen", "64", "--skip-verify"]
    if args.closed_program:
        if project_contract is not None or args.inspection_sysroot != sysroot:
            raise ValueError("closed-program.inspection-context-mismatch")
        if args.immutable_driver:
            backend.extend(["--immutable-driver", args.immutable_driver])
        backend.extend(["--closed-program-source", args.source, "--fence-clang", "clang",
                        "--fence-sysroot", sysroot])
    if args.csr_execution_binding:
        try:
            from .csr_execution_binding import checked_execution
            if args.privileged_environment_sidecar or not args.csr_architecture_profile or not csr_environment:
                raise ValueError("CSR_EXECUTION_AUTHORITY_CONFLICT_OR_MISSING")
            path, digest = args.csr_execution_binding
            selected = [f["fragment"].get("fragmentId") or f["fragment"]["id"] for f in raw_findings]
            if set(profiles_from_payload(profile)) != set(selected):
                raise ValueError("CSR_EXECUTION_PROFILE_MISMATCH")
            snapshot = checked_execution(Path(path).read_bytes(), digest, csr_environment,
                                         selected, "sha256:" + sha256(source_snapshot).hexdigest())
            execution_path = raw.with_name("csr-execution.snapshot.json")
            atomic_json(execution_path, snapshot)
            backend.extend(("--privileged-execution-sidecar", str(execution_path.resolve())))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return preflight_failure("csr_execution_binding", exc)
    if args.privileged_environment_sidecar:
        try:
            environment = load_privileged_environment_manifest(
                args.privileged_environment_sidecar, source=args.source,
            )
            validate_privileged_environment_pipeline_authority(environment)
            raw_value = json.loads(raw.read_text(encoding="utf-8"))
            raw_findings = (raw_value if isinstance(raw_value, list)
                            else raw_value.get("findings", []))
            fragment_ids = {
                str(item.get("fragment", {}).get("fragmentId") or
                    item.get("fragment", {}).get("id"))
                for item in raw_findings if isinstance(item, dict)
            }
            if environment.fragment_id not in fragment_ids:
                raise PrivilegedEnvironmentError(
                    "PRIV_ENV_FRAGMENT_ID_MISMATCH",
                    "configured fragment is absent from the frontend report",
                )
            if (environment.relation is EnvironmentRelationKind.FUNCTIONAL
                    and not args.allow_functional_fallbacks):
                raise PrivilegedEnvironmentError(
                    "PRIV_ENV_FUNCTIONAL_POLICY_DISABLED",
                    "functional route requires --allow-functional-fallbacks",
                )
            backend.extend(("--privileged-execution-sidecar", str(environment.execution_sidecar)))
            if environment.system_instruction_authority is not None:
                backend.extend(('--system-instruction-authority', str(environment.system_instruction_authority)))
            if environment.deployment is not None:
                backend.extend(('--privileged-deployment', str(environment.deployment)))
            if environment.runtime_registry is not None:
                backend.extend(("--privileged-runtime-registry",
                                str(environment.runtime_registry)))
            if environment.functional_registry is not None:
                backend.extend(("--privileged-functional-registry", str(environment.functional_registry)))
            if environment.observability_sidecar is not None:
                backend.extend(("--privileged-observability-sidecar", str(environment.observability_sidecar)))
            if environment.ignored_state_sidecar is not None:
                backend.extend(("--privileged-ignored-state-declarations", str(environment.ignored_state_sidecar)))
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return preflight_failure("privileged_environment_binding", exc)
    if args.allow_functional_fallbacks:
        backend.append("--allow-functional-fallbacks")
    if args.csr_architecture_profile:
        backend.extend(("--csr-architecture-profile", str(Path(args.csr_architecture_profile).resolve())))
    if args.csr_target_build_contract:
        backend.extend(("--csr-target-build-contract", args.csr_target_build_contract))
    if args.csr_environment_contract:
        backend.extend(("--csr-environment-contract",
                        str(Path(args.csr_environment_contract).resolve())))
    if args.instruction_stream_sync_registry:
        try:
            sync_registry = load_instruction_stream_sync_registry(
                args.instruction_stream_sync_registry, source_path=args.source,
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return preflight_failure("instruction_stream_sync_binding", exc)
        backend.extend(("--instruction-stream-sync-registry",
                        str(Path(args.instruction_stream_sync_registry).resolve())))
    try:
        back = subprocess.run(backend, text=True, capture_output=True, check=False)
    except OSError as exc:
        return preflight_failure("backend_launch", exc, "evaluation.translation-backend-launch-failed")
    (report.parent / "backend.stdout").write_text(back.stdout, encoding="utf-8")
    (report.parent / "backend.stderr").write_text(back.stderr, encoding="utf-8")
    if back.returncode:
        print(back.stderr, file=sys.stderr)
        try:
            from .translation_backend_failure import write_failure
            write_failure(report, args.source,
                          [sys.executable, "-m", "riscv2x86_py.automatic_translation_command", *sys.argv[1:]],
                          backend, back)
        except (OSError, ValueError, TypeError) as diagnostic_error:
            print("Backend failure diagnostic could not be saved: " + str(diagnostic_error), file=sys.stderr)
    # Positive backend exit codes include semantic terminal/withheld outcomes.
    # Classify authenticated artifacts before deciding the command exit code.
    if back.returncode >= 0 and report.is_file():
        failure_stage = "authority_materialization"
        try:
            load_translation_attempt_archive(str(report) + ".attempts.json")
            translated = json.loads(report.read_text(encoding="utf-8"))
            if not isinstance(translated, dict):
                raise ValueError("translated report root must be an object")
            if project_contract is not None:
                from .project_build_contract import validate as validate_project
                validate_project(project_contract,source=args.source)
                translated['projectBuildContract']=project_contract
                translated['projectCompilerCompatibility']=project_compatibility
            prepare_l2_authority(translated, compiler_functions, args.frontend,
                                 closed_program=args.closed_program)
            from .contract_consumption import consumption_receipt
            atomic_json(report.with_name('contract-consumption.json'),consumption_receipt(
                args.source,translated,csr=csr_environment,sync=sync_registry,
                paths={'csr_environment':args.csr_environment_contract,
                       'instruction_stream_sync':args.instruction_stream_sync_registry}))
            atomic_json(report, translated)
            # Authority changes attempt and candidate identities, so the
            # archive must be regenerated before candidate staging.
            findings = load_report(str(report))
            save_translation_attempt_archive(
                tuple(terminal_attempt_from_finding(item, index)
                      for index, item in enumerate(findings)),
                str(report) + ".attempts.json",
            )
            failure_stage = "l3_intent_production"
            if args.l3_intent_producer:
                from .l3_intent_ingress import produce_intents
                translated = produce_intents(args.source, report, args.l3_intent_producer)
                atomic_json(report, translated)
            elif any(f.get("l3IntentProfile") is not None or f.get("l3IntentReceipt") is not None
                     for f in translated.get("findings", [])):
                raise ValueError("l3.intent.explicit-producer-not-selected")
            elif ((args.closed_program or args.discover_l3) and not args.immutable_driver
                  and not args.csr_environment_contract and not args.privileged_environment_sidecar
                  and not args.instruction_stream_sync_registry):
                from .l3_discovery import discover
                discovered = discover(args.source, report, translated)
                if discovered is not translated:
                    atomic_json(report, discovered)
                    translated = discovered
            failure_stage = "requirement_classification"
            manifest = classify_l2_requirements(translated)
            atomic_json(str(report) + ".l2-requirements.json", manifest)
            l3 = classify_l3_requirements(translated)
            atomic_json(str(report) + ".l3-requirements.json", l3.to_dict())
            failure_stage = "requirement_staging"
            write_requirement_staging(report, returncode=back.returncode,
                                      validation_plan=args.validation_plan)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            try:
                write_requirement_failure(report, exc, failure_stage)
            except (OSError, ValueError) as diagnostic_error:
                print("Requirement failure diagnostic could not be saved: " +
                      str(diagnostic_error), file=sys.stderr)
            print("Requirement classification failed: " + str(exc), file=sys.stderr)
            return 2
    elif back.returncode == 0:
        print("Translation completed without a translated report", file=sys.stderr)
        return 2
    return back.returncode


if __name__ == "__main__":
    raise SystemExit(main())
