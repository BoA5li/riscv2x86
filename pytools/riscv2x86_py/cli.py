from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .ghidra_pythonrun_bridge import (
    GhidraPythonRunError,
    load_riscv_register_resolver_via_pythonrun,
)
from .pipeline import run
from .frontend_report_admission import validate_frontend_report
from .abi_sidecar import load_abi_call_sidecar, load_target_abi_wrapper_registry
from .whole_function_sidecar import load_whole_function_sidecar
from .privileged_pipeline_inputs import load_privileged_pipeline_inputs
from .pipeline_validation_context import load_pipeline_validation_context
from .instruction_stream_sync_contracts import load_instruction_stream_sync_registry
from .csr_environment_contract import load_csr_environment_contract


def main() -> int:
    ap = argparse.ArgumentParser("riscv2x86-py")

    ap.add_argument(
        "--in",
        dest="inp",
        required=False,
        help="Input report.json from the C++ classifier",
    )

    ap.add_argument(
        "--out",
        required=False,
        help="Output translated report.json",
    )

    ap.add_argument(
        "--xlen",
        type=int,
        choices=[32, 64],
        default=64,
        help="RISC-V XLEN; default: 64",
    )

    ap.add_argument(
        "--ghidra-install-dir",
        default=None,
        help=(
            "Ghidra installation directory. "
            "If omitted, the pythonRun bridge uses its configured/default path."
        ),
    )

    ap.add_argument(
        "--ghidra-language-id",
        default=None,
        help=(
            "Optional explicit Ghidra RISC-V Language ID. "
            "For example: RISCV:LE:64:default."
        ),
    )

    ap.add_argument("--require-frontend-analysis", action="store_true",
                    help="Require a complete, versioned frontend analysis report.")
    ap.add_argument(
        "--skip-verify",
        action="store_true",
        help=(
            "Skip Phase 8 verification. "
            "Output findings will be marked not_verified."
        ),
    )
    ap.add_argument(
        "--validation-context",
        default=None,
        help=(
            "Versioned unified Phase-8 validation context containing the plan, "
            "environment, runtime registry, artifacts and observations."
        ),
    )
    ap.add_argument(
        "--allow-functional-fallbacks",
        action="store_true",
        help=(
            "Allow only explicitly registered functional-equivalence "
            "fallbacks when strict architecture-semantic equivalence is "
            "unavailable. Default: fail closed."
        ),
    )
    ap.add_argument(
        "--abi-call-sidecar",
        default=None,
        help="Versioned Phase-4 ABI call-sidecar JSON, keyed by fragmentId.",
    )
    ap.add_argument(
        "--abi-wrapper-registry",
        default=None,
        help="Versioned target ABI wrapper-registry JSON.",
    )
    ap.add_argument(
        "--whole-function-sidecar",
        default=None,
        help="Versioned frontend whole-function facts and registered renderer contracts.",
    )
    ap.add_argument("--immutable-driver", type=json.loads)
    ap.add_argument("--closed-program-source", type=Path,
                    help="Whole main, ordinary private WB memory, trusted libc, no asynchronous observers")
    ap.add_argument("--isolated-fence-source", type=Path,
                    help="Closed main program with private WB memory, trusted libc and no asynchronous observers")
    ap.add_argument("--fence-clang", default="clang-10")
    ap.add_argument("--fence-sysroot", default="/usr/riscv64-linux-gnu")
    ap.add_argument("--assume-ordinary-wb-scalar-order", action="store_true",
                    help="Declare ordinary coherent WB scalar accesses across fences, excluding streaming and special accesses")
    ap.add_argument("--assume-ordinary-wb-read-order", action="store_true",
                    help="Admit scoped read-fence lowering for ordinary write-back coherent loads, "
                         "including across caller boundaries, under ordering refinement.")
    ap.add_argument("--system-instruction-authority")
    ap.add_argument("--privileged-deployment")
    ap.add_argument(
        "--privileged-execution-sidecar",
        default=None,
        help="Versioned Phase-4 privileged execution facts keyed by fragmentId.",
    )
    ap.add_argument(
        "--privileged-runtime-registry",
        default=None,
        help="Versioned strict privileged runtime-contract registry.",
    )
    ap.add_argument(
        "--privileged-functional-registry",
        default=None,
        help="Versioned privileged functional-fallback contract registry.",
    )
    ap.add_argument(
        "--privileged-observability-sidecar",
        default=None,
        help="Versioned functional-observability authority declarations.",
    )
    ap.add_argument(
        "--privileged-ignored-state-declarations",
        default=None,
        help="Versioned explicit ignored privileged-state declarations.",
    )
    ap.add_argument(
        "--instruction-stream-sync-registry",
        default=None,
        help="Versioned independent instruction-stream synchronization registry.",
    )
    ap.add_argument("--csr-target-build-contract", choices=("automatic-gcc-separate-tu-no-lto-v1",))
    ap.add_argument("--csr-architecture-profile")
    ap.add_argument(
        "--csr-environment-contract",
        default=None,
        help="Content-bound CSR runtime, counter-relation, and renderer contract.",
    )

    args = ap.parse_args()

    # Make package shadowing immediately observable in launcher logs.  The
    # path is diagnostic provenance only and is not used by any translation
    # decision.
    print("[riscv2x86-py] backend module:", Path(__file__).resolve())

    if not args.inp:
        ap.error("--in is required")

    if not args.out:
        ap.error("--out is required")
    if args.skip_verify and args.validation_context is not None:
        ap.error("--skip-verify cannot be combined with --validation-context")
    if not args.skip_verify and args.validation_context is None:
        ap.error("--validation-context is required unless --skip-verify is used")

    try:
        validate_frontend_report(args.inp, require_current=args.require_frontend_analysis)
    except (OSError, ValueError) as exc:
        print(f"[riscv2x86-py] frontend report rejected: {exc}", file=sys.stderr)
        return 2

    try:
        # 使用已经由 integration test 覆盖的 Ghidra support/pythonRun 路径。
        resolver = load_riscv_register_resolver_via_pythonrun(
            xlen=args.xlen,
            ghidra_install_dir=args.ghidra_install_dir,
            language_id=args.ghidra_language_id,
        )
        selected_installation=getattr(resolver,'installation_dir',None)
        if selected_installation is not None:
            # The register-query default and the in-process p-code runtime
            # must use one canonical selection, including when no CLI option
            # was supplied. This process is the backend tool environment.
            os.environ['GHIDRA_INSTALL_DIR']=selected_installation
    except GhidraPythonRunError as exc:
        print(
            "[riscv2x86-py] cannot initialize Ghidra "
            "support/pythonRun register resolver:\n"
            f"{exc}",
            file=sys.stderr,
        )
        return 2

    try:
        abi_call_sidecar = (
            None if args.abi_call_sidecar is None
            else load_abi_call_sidecar(args.abi_call_sidecar)
        )
        abi_wrapper_registry = (
            None if args.abi_wrapper_registry is None
            else load_target_abi_wrapper_registry(args.abi_wrapper_registry)
        )
        whole_function_sidecar = (
            None if args.whole_function_sidecar is None
            else load_whole_function_sidecar(args.whole_function_sidecar)
        )
        privileged_pipeline_inputs = load_privileged_pipeline_inputs(
            execution_sidecar_path=args.privileged_execution_sidecar,
            system_instruction_authority_path=args.system_instruction_authority,
            deployment_path=args.privileged_deployment,
            runtime_registry_path=args.privileged_runtime_registry,
            functional_registry_path=args.privileged_functional_registry,
            observability_sidecar_path=args.privileged_observability_sidecar,
            ignored_state_declarations_path=(
                args.privileged_ignored_state_declarations
            ),
            allow_functional_fallbacks=args.allow_functional_fallbacks,
        )
        instruction_stream_sync_registry = (
            None if args.instruction_stream_sync_registry is None
            else load_instruction_stream_sync_registry(
                args.instruction_stream_sync_registry
            )
        )
        csr_environment_contract = (
            None if args.csr_environment_contract is None
            else load_csr_environment_contract(args.csr_environment_contract)
        )
        validation_runner = (
            None if args.validation_context is None
            else load_pipeline_validation_context(args.validation_context)
        )
        from .csr_architecture_profile import load_profile
        csr_architecture_profile = (None if args.csr_architecture_profile is None
                                    else load_profile(args.csr_architecture_profile))
        stats = run(
            args.inp,
            args.out,
            xlen=args.xlen,
            language=None,
            register_name_resolver=resolver,
            verify_enabled=not args.skip_verify,
            abi_call_sidecar=abi_call_sidecar,
            abi_wrapper_registry=abi_wrapper_registry,
            whole_function_sidecar=whole_function_sidecar,
            privileged_pipeline_inputs=privileged_pipeline_inputs,
            instruction_stream_sync_registry=instruction_stream_sync_registry,
            csr_architecture_profile=csr_architecture_profile,
            csr_target_build_contract=args.csr_target_build_contract,
            csr_runtime_registry=(None if csr_environment_contract is None
                                  else csr_environment_contract.runtime_registry),
            csr_renderer_registry=(None if csr_environment_contract is None
                                   else csr_environment_contract.renderer_registry),
            allow_functional_fallbacks=args.allow_functional_fallbacks,
            validation_runner=validation_runner,
            isolated_fence_source=args.isolated_fence_source, closed_program_source=args.closed_program_source, immutable_driver=args.immutable_driver,
            fence_clang=args.fence_clang, fence_sysroot=args.fence_sysroot,
            assume_ordinary_wb_read_order=args.assume_ordinary_wb_read_order,
            assume_ordinary_wb_scalar_order=args.assume_ordinary_wb_scalar_order,
        )
    except Exception as exc:
        # Diagnostic failure must never replace the original pipeline exception.
        import traceback
        try:
            from .translation_backend_failure import digest
            failure = {"schemaVersion": "riscv2x86.translation-pipeline-failure.v1",
                       "semanticApproval": False, "backendExecuted": True,
                       "exceptionType": type(exc).__name__, "message": str(exc),
                       "traceback": traceback.format_exc(),
                       "inputDigest": digest(Path(args.inp).read_bytes())}
            with Path(str(args.out) + ".pipeline-failure.json").open("x", encoding="utf-8") as stream:
                json.dump(failure, stream, ensure_ascii=False, indent=2)
        except (OSError, TypeError, ValueError) as diagnostic_error:
            print("Pipeline diagnostic could not be saved: " + str(diagnostic_error), file=sys.stderr)
        print(
            "[riscv2x86-py] translation pipeline failed: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1

    print("[riscv2x86-py] done:")
    print(json.dumps(stats, ensure_ascii=False, indent=2))

    return 0 if stats.get("failed", 0) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
