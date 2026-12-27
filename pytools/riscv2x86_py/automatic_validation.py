"""Validators used by the zero-configuration corpus entry point."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import os
import shutil
from typing import Mapping, Sequence

from .l0_build_matrix import run_l0_build_matrix
from .l0_manifest_builder import build_l0_reference_manifest
from .runtime_dependency_binding import resolve_runtime_contracts
from .translation_validation import ValidationLayerResult, ValidationLevel
from .validation_status import ValidationStatus, PreservationMode

AUTO_L0_SCHEMA = "riscv2x86.auto-l0-runner.v1"
AUTO_L1_SCHEMA = "riscv2x86.auto-l1-runner.v1"
AUTO_L1_SCHEMA_V2 = "riscv2x86.auto-l1-runner.v2"
AUTO_L1_SCHEMA_V3 = "riscv2x86.auto-l1-runner.v3"
AUTO_L1_SCHEMA_V4 = "riscv2x86.auto-l1-runner.v4"
_SHA = re.compile(r"^sha256:[0-9a-f]{64}$")
from .runtime_observation_contracts import COUNTER_OBSERVATION_CONTRACTS as _COUNTER_DOMAIN_CONTRACTS


def _evidence(payload: Mapping[str, object]) -> str:
    value = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return "sha256:" + sha256(value).hexdigest()


def build_auto_l0_validator(config: Mapping[str, object]):
    expected = {"schemaVersion", "sourcePath", "sourceDigest", "targetPath",
                "targetDigest", "workDirectory", "linkKind", "timeoutSeconds"}
    from . import l0_local_rmw as rmw
    local_rmw = config.get('schemaVersion') == rmw.SCHEMA
    if local_rmw:
        expected.add('buildProfile')
        if config.get('buildProfile') != rmw.PROFILE or config.get('linkKind') != 'executable':
            raise ValueError('L0_INVALID_LOCAL_RMW_PROFILE')
    shared_source=config.get('schemaVersion')=='riscv2x86.auto-l0-runner.v2'
    if (set(config) != expected | ({'sourceCompiler','sourceCompilerDigest'} if shared_source else set())
            or config.get('schemaVersion') not in {AUTO_L0_SCHEMA,'riscv2x86.auto-l0-runner.v2',rmw.SCHEMA}):
        raise ValueError("automatic L0 config fields/schema are invalid")
    if shared_source and (not isinstance(config['sourceCompiler'],str) or not config['sourceCompiler']
            or not isinstance(config['sourceCompilerDigest'],str) or _SHA.fullmatch(config['sourceCompilerDigest']) is None):
        raise ValueError('L0_SOURCE_COMPILER_BINDING_INVALID')
    for name in ("sourcePath", "targetPath", "workDirectory", "linkKind"):
        if not isinstance(config.get(name), str) or not config[name]:
            raise ValueError("automatic L0 " + name + " is invalid")
    for name in ("sourceDigest", "targetDigest"):
        if not isinstance(config.get(name), str) or _SHA.fullmatch(str(config[name])) is None:
            raise ValueError("automatic L0 digest is invalid")
    timeout = config.get("timeoutSeconds")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        raise ValueError("automatic L0 timeout is invalid")
    if config["linkKind"] not in {"executable", "shared_library"}:
        raise ValueError("automatic L0 link kind is invalid")

    def validate(**kwargs: object) -> ValidationLayerResult:
        if kwargs.get("level") is not ValidationLevel.L0:
            return ValidationLayerResult(ValidationLevel.L0, ValidationStatus.FAILED,
                                         detail="automatic L0 invoked for wrong level")
        source, target = Path(str(config["sourcePath"])), Path(str(config["targetPath"]))
        if ("sha256:" + sha256(source.read_bytes()).hexdigest() != config["sourceDigest"] or
                "sha256:" + sha256(target.read_bytes()).hexdigest() != config["targetDigest"]):
            return ValidationLayerResult(ValidationLevel.L0, ValidationStatus.FAILED,
                                         detail="automatic L0 source/target digest mismatch")
        try:
            compiler='riscv64-linux-gnu-gcc'
            if shared_source:
                from .time_trace_harness import digest
                compiler=config['sourceCompiler']
                if digest(compiler)!=config['sourceCompilerDigest']:
                    raise ValueError('L0_SOURCE_COMPILER_IDENTITY_MISMATCH')
            from .project_validation_operation import active
            project=active()
            if local_rmw and project is not None:
                raise ValueError('L0_LOCAL_RMW_PROJECT_CONFLICT')
            project_cells=[]
            project_options = rmw.reference_options() if local_rmw else {}
            if project is not None:
                from .project_build_contract import profile
                from .project_artifact_build import build as build_project
                cc,left_flags=profile(project,'source');_,right_flags=profile(project,'target')
                compiler=cc
                project_options={'source_flags_override':left_flags,'target_flags_override':right_flags,
                    'target_link_flags_override':profile(project,'target',driver=True)[1]}
                deps=resolve_runtime_contracts((kwargs['translation_artifact'].runtime_contract_id,))
                for side,path in (('source',source),('target',target)):
                    artifact=kwargs[side+'_program_artifact']
                    destination=Path(str(config['workDirectory'])).with_name(Path(str(config['workDirectory'])).name+'-project')/side/Path(artifact.artifact_path).name
                    receipt=build_project(project,side,path,destination,artifact.artifact_kind,
                        include_directories=deps.include_directories,libraries=deps.library_paths,timeout=timeout)
                    if receipt['artifactDigest']!=artifact.artifact_digest:
                        raise ValueError('PROJECT_L0_ACTUAL_ARTIFACT_REBUILD_MISMATCH:'+side)
                    from .l0_build_matrix import _inspect_elf,_source_elf_abi_error,_target_elf_abi_error,_run as matrix_run
                    elf,detail=_inspect_elf(Path(artifact.artifact_path),destination.parent,matrix_run,timeout)
                    error=(_source_elf_abi_error(elf,artifact_kind=artifact.artifact_kind) if side=='source'
                        else _target_elf_abi_error(elf,artifact_kind=artifact.artifact_kind)) if elf is not None else detail
                    if elf is None or error:raise ValueError('PROJECT_L0_ACTUAL_ELF_INVALID:'+side+':'+error)
                    project_cells.append({'id':'project-actual-'+side,'status':'verified',
                        'contractIdentity':project['contractIdentity'],'artifactDigest':artifact.artifact_digest,
                        'rebuildIdentity':receipt['buildIdentity']})
            matrix, reference_source, reference_target = build_l0_reference_manifest(
                source_path=source, target_path=target,
                output_directory=Path(str(config["workDirectory"])),
                translation=kwargs["translation_artifact"],
                link_kind=str(config["linkKind"]), timeout=timeout,
                source_compiler=compiler, **project_options,
            )
            # Evaluation build artifacts are an independent binding.  Their bytes
            # must equal the oracle build before the matrix is replayed.
            supplied_source = kwargs["source_program_artifact"]
            supplied_target = kwargs["target_program_artifact"]
            source_digest=reference_source.artifact_digest
            if shared_source:
                from .l0_build_matrix import _inspect_elf,_source_elf_abi_error,_run as matrix_run
                if supplied_source.artifact_kind!='shared_library':
                    raise ValueError('L0_SOURCE_SHARED_LIBRARY_REQUIRED')
                oracle=Path(str(config['workDirectory']))/'source.rv64.so'
                built=_run((compiler,'-std=gnu11','-O0','-Wall','-Wextra','-Werror',
                    '-march=rv64gc','-mabi=lp64d','-fPIC','-shared',str(source),'-o',str(oracle)),oracle.parent,timeout)
                elf,detail=_inspect_elf(oracle,oracle.parent,matrix_run,timeout)
                if built.returncode or elf is None or _source_elf_abi_error(elf,artifact_kind='shared_library'):
                    raise ValueError('L0_SOURCE_SHARED_LIBRARY_ORACLE_FAILED:'+built.stderr+detail)
                source_digest=digest(oracle)
                if (digest(supplied_source.artifact_path)!=supplied_source.artifact_digest
                        or digest(compiler)!=config['sourceCompilerDigest']):
                    raise ValueError('L0_SOURCE_SHARED_LIBRARY_OR_COMPILER_CHANGED')
            if project is None and (supplied_source.artifact_digest != source_digest or
                    supplied_target.artifact_digest != reference_target.artifact_digest):
                return ValidationLayerResult(ValidationLevel.L0, ValidationStatus.FAILED,
                                             detail="evaluation/reference artifact mismatch: " + ",".join(
                                                 side for side, actual, expected in (
                                                     ("source", supplied_source.artifact_digest, source_digest),
                                                     ("target", supplied_target.artifact_digest, reference_target.artifact_digest))
                                                 if actual != expected))
            result=run_l0_build_matrix(
                matrix, kwargs["translation_artifact"], reference_source if shared_source or project is not None else supplied_source,
                reference_target if project is not None else supplied_target,
                target_environment=kwargs.get("target_environment"),
            )
            if project is not None:
                from .l0_build_matrix import _finish
                return _finish(matrix,[*project_cells,*json.loads(result.detail)])
            if shared_source:
                from .l0_build_matrix import _finish
                cells=json.loads(result.detail)
                cells.insert(0,{'id':'source-rv64-shared-library','status':'verified',
                    'detail':'independent shared-library rebuild and RV64 LP64D ELF ABI check',
                    'artifactDigest':supplied_source.artifact_digest,'oracleDigest':source_digest,
                    'objectDigest':reference_source.artifact_digest,'compilerDigest':config['sourceCompilerDigest']})
                return _finish(matrix,cells)
            return result
        except OSError as exc:
            return ValidationLayerResult(ValidationLevel.L0, ValidationStatus.INCONCLUSIVE,
                                         detail=f"automatic L0 unavailable: {type(exc).__name__}: {exc}")
        except (RuntimeError, ValueError) as exc:
            return ValidationLayerResult(ValidationLevel.L0, ValidationStatus.FAILED,
                                         detail=f"automatic L0 failed: {type(exc).__name__}: {exc}")
    return validate


def _run(argv: Sequence[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=cwd, text=True, capture_output=True,
                          timeout=timeout, check=False)


def _scalar_wrapper(functions: Sequence[Mapping[str, object]]) -> str:
    lines = ["#include <stdint.h>", "#include <stdio.h>"]
    for function in functions:
        name = function.get("name")
        return_type = function.get("returnType")
        parameter_types = function.get("parameterTypes")
        if (not isinstance(name, str) or re.fullmatch(r"[A-Za-z_]\w*", name) is None
                or not isinstance(return_type, str) or not return_type
                or not isinstance(parameter_types, list)
                or not all(isinstance(item, str) and item for item in parameter_types)):
            raise ValueError("automatic scalar harness function signature is invalid")
        params = ", ".join(parameter_types) if parameter_types else "void"
        lines.append(f"{return_type} {name}({params});")
    lines.append("int main(void){")
    values = ("0", "1", "UINT64_MAX", "UINT64_C(0x7fffffff)",
              "UINT64_C(0x80000000)", "UINT64_C(0xffffffff)",
              "UINT64_C(0x5a17d3e4c29b806f)", "UINT64_C(0xc4ceb9fe1a85ec53)")
    for function in functions:
        name, arity = function.get("name"), function.get("arity")
        if not isinstance(name, str) or re.fullmatch(r"[A-Za-z_]\w*", name) is None:
            raise ValueError("automatic scalar harness function name is invalid")
        if isinstance(arity, bool) or not isinstance(arity, int) or arity < 0 or arity > 3:
            raise ValueError("automatic scalar harness supports zero to three arguments")
        if arity == 0:
            if function.get("returnType") == "void":
                lines.append(f'{name}(); printf("{name}=completed\\n");')
            else:
                lines.append(f'printf("{name}=%llu\\n",(unsigned long long){name}());')
        else:
            indices = [f"i{n}" for n in range(arity)]
            loops = "".join(f"for(unsigned {i}=0;{i}<8;++{i}){{" for i in indices)
            args = ",".join(f"(uint64_t)v[{i}]" for i in indices)
            lines.append("{static const uint64_t v[8]={" + ",".join(values) + "};" + loops)
            lines.append(f'printf("{name}:%llu\\n",(unsigned long long){name}({args}));')
            lines.append("}" * arity + "}")
    lines.append("return 0;}")
    return "\n".join(lines) + "\n"


def _counter_domain_wrapper(function: Mapping[str, object]) -> str:
    """Observe a nondeterministic counter through a relational L1 contract.

    Absolute source and target values are intentionally never compared.  The
    wrapper records enough raw summary for replay while the comparator checks
    only non-decreasing order, progress, and successful termination.
    """
    name = function.get("name")
    return_type = function.get("returnType")
    parameter_types = function.get("parameterTypes")
    if (not isinstance(name, str) or re.fullmatch(r"[A-Za-z_]\w*", name) is None
            or return_type == "void" or not isinstance(return_type, str)
            or parameter_types != [] or function.get("arity") != 0):
        raise ValueError(
            "counter-domain L1 requires exactly one zero-argument value function"
        )
    return "\n".join((
        "#define _POSIX_C_SOURCE 200809L",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "#include <time.h>",
        f"{return_type} {name}(void);",
        "int main(void){",
        "  const unsigned samples=16;",
        f"  uint64_t first=(uint64_t){name}(), previous=first, current=first;",
        "  int monotonic=1, advanced=0;",
        "  const struct timespec delay={0,1000000};",
        "  for(unsigned i=1;i<samples;++i){",
        "    (void)nanosleep(&delay,0);",
        f"    current=(uint64_t){name}();",
        "    if(current<previous) monotonic=0;",
        "    if(current>previous) advanced=1;",
        "    previous=current;",
        "  }",
        f'  printf("counter={name};samples=%u;first=%llu;last=%llu;monotonic=%d;advanced=%d\\n",',
        "    samples,(unsigned long long)first,(unsigned long long)current,monotonic,advanced);",
        "  return 0;",
        "}",
    )) + "\n"


def _counter_domain_observation(stdout: str) -> dict[str, object] | None:
    pattern = re.compile(
        r"^counter=(?P<function>[A-Za-z_]\w*);samples=(?P<samples>[0-9]+);"
        r"first=(?P<first>[0-9]+);last=(?P<last>[0-9]+);"
        r"monotonic=(?P<monotonic>[01]);advanced=(?P<advanced>[01])$"
    )
    lines = [match for line in stdout.splitlines()
             if (match := pattern.fullmatch(line)) is not None]
    if len(lines) != 1:
        return None
    match = lines[0]
    return {
        "function": match.group("function"),
        "samples": int(match.group("samples")),
        "first": int(match.group("first")),
        "last": int(match.group("last")),
        "monotonic": match.group("monotonic") == "1",
        "advanced": match.group("advanced") == "1",
    }


def _counter_relation_wrapper(function: Mapping[str, object]) -> str:
    """Observe a function whose result is a proved relation between two reads."""
    name = function.get("name")
    return_type = function.get("returnType")
    if (not isinstance(name, str) or re.fullmatch(r"[A-Za-z_]\w*", name) is None
            or not isinstance(return_type, str) or return_type == "void"
            or function.get("arity") != 0 or function.get("parameterTypes") != []
            or function.get("counterReturnSemantics") != "relational"):
        raise ValueError("counter-relation L1 function shape is invalid")
    return "\n".join((
        "#include <stdint.h>", "#include <stdio.h>", f"{return_type} {name}(void);",
        "int main(void){", "  const unsigned samples=16;", "  unsigned true_count=0;",
        "  int boolean_results=1;", "  for(unsigned i=0;i<samples;++i){",
        f"    uint64_t value=(uint64_t){name}();",
        "    if(value>1) boolean_results=0;", "    if(value==1) ++true_count;", "  }",
        f'  printf("counter_relation={name};samples=%u;true=%u;boolean=%d\\n",',
        "    samples,true_count,boolean_results);", "  return 0;", "}",
    )) + "\n"


def _counter_relation_observation(stdout: str) -> dict[str, object] | None:
    pattern = re.compile(
        r"^counter_relation=(?P<function>[A-Za-z_]\w*);samples=(?P<samples>[0-9]+);"
        r"true=(?P<true>[0-9]+);boolean=(?P<boolean>[01])$"
    )
    matches = [match for line in stdout.splitlines()
               if (match := pattern.fullmatch(line)) is not None]
    if len(matches) != 1:
        return None
    match = matches[0]
    return {"function": match.group("function"), "samples": int(match.group("samples")),
            "trueCount": int(match.group("true")),
            "booleanResults": match.group("boolean") == "1"}


def _memory_object_wrapper(functions: Sequence[Mapping[str, object]]) -> str:
    """Build a bounded L1 harness for one declared integer-pointer object.

    The object is deliberately larger than the currently supported fixed load/store
    offsets.  Its entire post-call state is serialized, so stores cannot pass merely
    because the function returned successfully.
    """
    if any(len(f.get('pointerParameters',[]))>1 for f in functions):
        from .multi_object_l1 import wrapper
        return wrapper(functions)
    lines = ["#include <stdint.h>", "#include <stdio.h>", "#include <string.h>"]
    for function in functions:
        name = function.get("name")
        return_type = function.get("returnType")
        parameter_types = function.get("parameterTypes")
        pointer_parameters = function.get("pointerParameters")
        if (not isinstance(name, str) or re.fullmatch(r"[A-Za-z_]\w*", name) is None
                or not isinstance(return_type, str) or not return_type
                or not isinstance(parameter_types, list)
                or not all(isinstance(item, str) and item for item in parameter_types)
                or not isinstance(pointer_parameters, list)
                or len(pointer_parameters) > 1
                or any(isinstance(item, bool) or not isinstance(item, int)
                       or item < 0 or item >= len(parameter_types)
                       for item in pointer_parameters)):
            raise ValueError("automatic memory-object harness signature is invalid")
        params = ", ".join(parameter_types) if parameter_types else "void"
        lines.append(f"{return_type} {name}({params});")
    lines.append("static void dump_object(const char *name,const void *object){ uint64_t p[4]; memcpy(p,object,sizeof p);")
    lines.append('printf("%s=[%016llx,%016llx,%016llx,%016llx]\\n",name,')
    lines.append("(unsigned long long)p[0],(unsigned long long)p[1],")
    lines.append("(unsigned long long)p[2],(unsigned long long)p[3]);}")
    lines.append("int main(void){")
    values = ("0", "1", "UINT64_MAX", "UINT64_C(0x7fffffff)",
              "UINT64_C(0x80000000)", "UINT64_C(0xffffffff)",
              "UINT64_C(0x5a17d3e4c29b806f)", "UINT64_C(0xc4ceb9fe1a85ec53)")
    if any(len(function.get("parameterTypes", [])) > len(function.get("pointerParameters", []))
           for function in functions):
        lines.append("static const uint64_t v[8]={" + ",".join(values) + "};")
    for function in functions:
        name = str(function["name"])
        return_type = str(function["returnType"])
        parameter_types = list(function["parameterTypes"])
        pointer_parameters = list(function["pointerParameters"])
        if not pointer_parameters:
            arity = len(parameter_types)
            indices = [f"i{index}" for index in range(arity)]
            loops = "".join(f"for(unsigned {item}=0;{item}<8;++{item}){{"
                            for item in indices)
            args = ",".join(
                f"({parameter_types[index]})v[{indices[index]}]"
                for index in range(arity)
            )
            lines.append("{" + loops)
            invocation = f"{name}({args})"
            if return_type == "void":
                lines.append(invocation + ";")
            else:
                lines.append(f'printf("{name}:return=%016llx\\n",'
                             f'(unsigned long long){invocation});')
            lines.append("}" * len(indices) + "}")
            continue
        pointer_index = int(pointer_parameters[0])
        scalar_indices = [index for index in range(len(parameter_types))
                          if index != pointer_index]
        loop_names = [f"i{index}" for index in range(len(scalar_indices))]
        loops = "".join(f"for(unsigned {item}=0;{item}<8;++{item}){{"
                        for item in loop_names)
        lines.append("{" + loops)
        from .automatic_batch_cli import _INTEGER_POINTER_TYPE
        pointer_type = parameter_types[pointer_index]
        if _INTEGER_POINTER_TYPE.fullmatch(pointer_type) is None:
            raise ValueError('memory harness pointee type is unsupported')
        pointee = ' '.join(x for x in pointer_type[:-1].split() if x not in {'const','volatile'})
        lines.append(f"{pointee} object[32/sizeof({pointee})] __attribute__((aligned(16)));")
        lines.append("const uint64_t initial[4]={UINT64_C(0x1122334455667788),"
                     "UINT64_C(0x8877665544332211),UINT64_C(0x0123456789abcdef),"
                     "UINT64_C(0xfedcba9876543210)}; memcpy(object,initial,sizeof initial);")
        scalar_by_param = dict(zip(scalar_indices, loop_names))
        args = []
        for index, parameter_type in enumerate(parameter_types):
            if index == pointer_index:
                args.append(f"({parameter_type})object")
            else:
                args.append(f"({parameter_type})v[{scalar_by_param[index]}]")
        invocation = f"{name}({','.join(args)})"
        if return_type == "void":
            lines.append(invocation + ";")
        else:
            lines.append(f'printf("{name}:return=%016llx\\n",'
                         f'(unsigned long long){invocation});')
        lines.append(f'dump_object("{name}:object",object);')
        lines.append("}" * len(loop_names) + "}")
    lines.append("return 0;}")
    return "\n".join(lines) + "\n"


def _memory_object_observations(stdout: str, *, multi_object: bool = False) -> list[dict[str, object]]:
    pattern = re.compile(
        r"^(?P<function>[A-Za-z_]\w*):object=\["
        r"(?P<values>[0-9a-f]{16}(?:,[0-9a-f]{16}){3})\]$"
    )
    from .multi_object_l1 import observations as multi_observations
    observations = multi_observations(stdout) if multi_object else []
    for order, line in enumerate(stdout.splitlines()):
        match = pattern.fullmatch(line)
        if match is not None:
            observations.append({
                "objectId": match.group("function") + ":arg-object",
                "order": order,
                "values": ["0x" + item for item in match.group("values").split(",")],
            })
    return observations


def _branch_domain_wrapper(functions: Sequence[Mapping[str, object]]) -> str:
    """Exercise four-argument branch selectors without an exponential product.

    Arguments zero and one receive equality, inequality, ordering, and width-boundary
    pairs.  Arguments two and three are distinct result sentinels.  This validates
    functional branch selection; normalized branch-event traces remain an L2 concern.
    """
    lines = ["#include <stdint.h>", "#include <stdio.h>"]
    for function in functions:
        name = function.get("name")
        return_type = function.get("returnType")
        parameter_types = function.get("parameterTypes")
        arity = function.get("arity")
        if (not isinstance(name, str) or re.fullmatch(r"[A-Za-z_]\w*", name) is None
                or not isinstance(return_type, str) or not return_type
                or not isinstance(parameter_types, list)
                or not all(isinstance(item, str) and item for item in parameter_types)
                or isinstance(arity, bool) or not isinstance(arity, int)
                or arity != len(parameter_types) or arity < 0 or arity > 4
                or function.get("pointerParameters", []) != []):
            raise ValueError("automatic branch-domain harness signature is invalid")
        lines.append(f"{return_type} {name}({', '.join(parameter_types) or 'void'});")
    lines.append("int main(void){")
    branch_cases = (
        ("0", "0", "UINT64_C(0x1111111111111111)", "UINT64_C(0x2222222222222222)"),
        ("1", "1", "UINT64_C(0x3333333333333333)", "UINT64_C(0x4444444444444444)"),
        ("0", "1", "UINT64_C(0x5555555555555555)", "UINT64_C(0xaaaaaaaaaaaaaaaa)"),
        ("1", "0", "UINT64_C(0x0123456789abcdef)", "UINT64_C(0xfedcba9876543210)"),
        ("UINT64_MAX", "0", "UINT64_C(0x13579bdf2468ace0)", "UINT64_C(0x02468ace13579bdf)"),
        ("0", "UINT64_MAX", "UINT64_C(0x7fffffffffffffff)", "UINT64_C(0x8000000000000000)"),
        ("UINT64_C(0x7fffffff)", "UINT64_C(0x80000000)", "3", "5"),
        ("UINT64_C(0x80000000)", "UINT64_C(0x7fffffff)", "7", "11"),
        ("UINT64_C(0x7fffffffffffffff)", "UINT64_C(0x8000000000000000)", "13", "17"),
        ("UINT64_C(0x8000000000000000)", "UINT64_C(0x7fffffffffffffff)", "19", "23"),
        ("UINT64_MAX", "UINT64_MAX", "29", "31"),
    )
    scalar_values = ("0", "1", "UINT64_MAX", "UINT64_C(0x7fffffff)",
                     "UINT64_C(0x80000000)", "UINT64_C(0xffffffff)",
                     "UINT64_C(0x5a17d3e4c29b806f)",
                     "UINT64_C(0xc4ceb9fe1a85ec53)")
    if any(function.get("arity") != 4 for function in functions):
        lines.append("static const uint64_t v[8]={" + ",".join(scalar_values) + "};")
    for function in functions:
        name = str(function["name"])
        return_type = str(function["returnType"])
        parameter_types = list(function["parameterTypes"])
        arity = int(function["arity"])
        if arity == 4:
            for case_index, values in enumerate(branch_cases):
                args = ",".join(
                    f"({parameter_types[index]})({values[index]})" for index in range(4)
                )
                invocation = f"{name}({args})"
                if return_type == "void":
                    lines.append(invocation + ";")
                    lines.append(f'printf("{name}:case={case_index}:completed\\n");')
                else:
                    lines.append(f'printf("{name}:case={case_index}:return=%016llx\\n",'
                                 f'(unsigned long long){invocation});')
            continue
        indices = [f"i{index}" for index in range(arity)]
        lines.append("{" + "".join(
            f"for(unsigned {item}=0;{item}<8;++{item}){{" for item in indices
        ))
        args = ",".join(
            f"({parameter_types[index]})v[{indices[index]}]" for index in range(arity)
        )
        invocation = f"{name}({args})"
        if return_type == "void":
            lines.append(invocation + ";")
        else:
            lines.append(f'printf("{name}:return=%016llx\\n",'
                         f'(unsigned long long){invocation});')
        lines.append("}" * len(indices) + "}")
    lines.append("return 0;}")
    return "\n".join(lines) + "\n"


def build_auto_l1_validator(config: Mapping[str, object]):
    legacy = {"schemaVersion", "mode", "sourcePath", "sourceDigest", "targetPath",
                "targetDigest", "functions", "workDirectory", "replayDirectory",
                "timeoutSeconds", "qemuBinary", "seed"}
    additions = {"harnessPath", "harnessDigest", "harnessManifestPath",
                 "harnessManifestDigest", "inputDomainId"}
    claim_fields = {"observationContract", "observableDimensions", "semanticLimitations"}
    schema = config.get("schemaVersion")
    if not ((schema == AUTO_L1_SCHEMA and set(config) == legacy)
            or (schema == AUTO_L1_SCHEMA_V2 and set(config) == legacy | additions)
            or (schema == AUTO_L1_SCHEMA_V3
                and set(config) == legacy | additions | claim_fields)
            or (schema == AUTO_L1_SCHEMA_V4
                and set(config) == legacy | additions | claim_fields | {'executionEnvironment'})):
        raise ValueError("automatic L1 config fields/schema are invalid")
    mode = config.get("mode")
    if schema==AUTO_L1_SCHEMA_V4 and not isinstance(config.get('executionEnvironment'),Mapping):
        raise ValueError('ISS_L1_EXECUTION_ENVIRONMENT_REQUIRED')
    if mode not in {"main", "scalar-functions", "memory-object-functions",
                    "branch-domain-functions",
                    "explicit-common-harness"}:
        raise ValueError("automatic L1 mode is unsupported")
    functions = config.get("functions")
    if not isinstance(functions, list):
        raise ValueError("automatic L1 functions must be an array")
    timeout = config.get("timeoutSeconds")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        raise ValueError("automatic L1 timeout is invalid")
    seed = config.get("seed")
    if isinstance(seed, bool) or not isinstance(seed, int) or seed < 0:
        raise ValueError("automatic L1 seed is invalid")
    harness_path = str(config.get("harnessPath", ""))
    harness_digest = str(config.get("harnessDigest", ""))
    harness_manifest_path = str(config.get("harnessManifestPath", ""))
    harness_manifest_digest = str(config.get("harnessManifestDigest", ""))
    input_domain_id = str(config.get("inputDomainId", "boundary-and-fixed-random-v1"))
    observation_contract = str(config.get(
        "observationContract", "legacy-process-observation-v1"
    ))
    dimensions = config.get(
        "observableDimensions", ["exit_code", "stderr", "stdout", "termination"]
    )
    limitations = config.get("semanticLimitations", [])
    if (not observation_contract
            or not isinstance(dimensions, list) or not dimensions
            or dimensions != sorted(set(dimensions))
            or not all(isinstance(item, str) and item for item in dimensions)
            or not isinstance(limitations, list)
            or limitations != sorted(set(limitations))
            or not all(isinstance(item, str) and item for item in limitations)):
        raise ValueError("automatic L1 observation claim is invalid")
    if mode == "explicit-common-harness":
        if (not harness_path or not harness_manifest_path
                or _SHA.fullmatch(harness_digest) is None
                or _SHA.fullmatch(harness_manifest_digest) is None or not input_domain_id):
            raise ValueError("explicit common harness binding is incomplete")
    elif schema in {AUTO_L1_SCHEMA_V2, AUTO_L1_SCHEMA_V3, AUTO_L1_SCHEMA_V4} and any((
            harness_path, harness_digest, harness_manifest_path,
            harness_manifest_digest)):
        raise ValueError("automatic L1 mode cannot carry an explicit harness")

    def validate(**kwargs: object) -> ValidationLayerResult:
        if kwargs.get("level") is not ValidationLevel.L1:
            return ValidationLayerResult(ValidationLevel.L1, ValidationStatus.FAILED,
                                         detail="automatic L1 invoked for wrong level")
        source, target = Path(str(config["sourcePath"])), Path(str(config["targetPath"]))
        work, replay = Path(str(config["workDirectory"])), Path(str(config["replayDirectory"]))
        work.mkdir(parents=True, exist_ok=True); replay.mkdir(parents=True, exist_ok=True)
        if ("sha256:" + sha256(source.read_bytes()).hexdigest() != config["sourceDigest"] or
                "sha256:" + sha256(target.read_bytes()).hexdigest() != config["targetDigest"]):
            return ValidationLayerResult(ValidationLevel.L1, ValidationStatus.FAILED,
                                         detail="automatic L1 source/target digest mismatch")
        try:
            translation = kwargs["translation_artifact"]
            counter_contract = _COUNTER_DOMAIN_CONTRACTS.get(
                translation.runtime_contract_id
            )
            if (counter_contract is not None and translation.preservation_mode
                    is not PreservationMode.FUNCTIONAL_EQUIVALENCE_ONLY):
                counter_contract = None
            counter_function: Mapping[str, object] | None = None
            counter_return_semantics = ""
            if counter_contract is not None:
                eligible = [item for item in functions
                            if item.get("arity") == 0
                            and item.get("returnType") != "void"
                            and item.get("parameterTypes") == []]
                if mode != "scalar-functions" or len(functions) != 1 or len(eligible) != 1:
                    detail = {
                        "runtimeContractId": translation.runtime_contract_id,
                        "requiredHarnessShape": "one-zero-argument-value-function",
                        "declaredFunctions": functions,
                    }
                    return ValidationLayerResult(
                        ValidationLevel.L1, ValidationStatus.INCONCLUSIVE,
                        _evidence(detail), json.dumps(detail, sort_keys=True),
                    )
                counter_function = eligible[0]
                counter_return_semantics = str(
                    counter_function.get("counterReturnSemantics", "unproved")
                )
                if counter_return_semantics not in {"direct", "relational"}:
                    detail = {
                        "runtimeContractId": translation.runtime_contract_id,
                        "reasonCode": "L1_COUNTER_RETURN_VALUE_FLOW_UNPROVED",
                        "declaredFunction": counter_function,
                    }
                    return ValidationLayerResult(
                        ValidationLevel.L1, ValidationStatus.INCONCLUSIVE,
                        _evidence(detail), json.dumps(detail, sort_keys=True),
                    )
            source_units, target_units = [source], [target]
            if mode in {"scalar-functions", "memory-object-functions",
                        "branch-domain-functions"}:
                source_wrapper, target_wrapper = work / "source-harness.c", work / "target-harness.c"
                wrapper = (_counter_domain_wrapper(counter_function)
                           if counter_function is not None and counter_return_semantics == "direct"
                           else _counter_relation_wrapper(counter_function)
                           if counter_function is not None and counter_return_semantics == "relational"
                           else _memory_object_wrapper(functions)
                           if mode == "memory-object-functions"
                           else _branch_domain_wrapper(functions)
                           if mode == "branch-domain-functions"
                           else _scalar_wrapper(functions))
                source_wrapper.write_text(wrapper, encoding="utf-8")
                target_wrapper.write_text(wrapper, encoding="utf-8")
                generated_harness_digest = "sha256:" + sha256(wrapper.encode("utf-8")).hexdigest()
                generated_manifest = {
                    "schemaVersion": "riscv2x86.generated-l1-harness.v1",
                    "mode": mode, "functions": functions, "seed": seed,
                    "inputDomainId": input_domain_id,
                    "configuredObservationContract": observation_contract,
                    "harnessDigest": generated_harness_digest,
                }
                generated_manifest_text = json.dumps(
                    generated_manifest, indent=2, sort_keys=True
                ) + "\n"
                generated_manifest_digest = "sha256:" + sha256(
                    generated_manifest_text.encode("utf-8")
                ).hexdigest()
                (work / "harness-manifest.json").write_text(
                    generated_manifest_text, encoding="utf-8"
                )
                source_units, target_units = [source_wrapper, source], [target_wrapper, target]
                (replay / "source-harness.c").write_text(source_wrapper.read_text(), encoding="utf-8")
                (replay / "target-harness.c").write_text(target_wrapper.read_text(), encoding="utf-8")
                (replay / "harness-manifest.json").write_text(
                    generated_manifest_text, encoding="utf-8"
                )
                effective_harness_digest = generated_harness_digest
                effective_manifest_digest = generated_manifest_digest
            elif mode == "explicit-common-harness":
                harness = Path(harness_path)
                manifest = Path(harness_manifest_path)
                if (not harness.is_file()
                        or "sha256:" + sha256(harness.read_bytes()).hexdigest() != harness_digest
                        or not manifest.is_file()
                        or "sha256:" + sha256(manifest.read_bytes()).hexdigest() != harness_manifest_digest):
                    return ValidationLayerResult(ValidationLevel.L1, ValidationStatus.FAILED,
                                                 detail="explicit harness manifest/content binding mismatch")
                replay_harness = replay / "explicit-common-harness.c"
                replay_harness.write_bytes(harness.read_bytes())
                (replay / "explicit-harness-manifest.json").write_bytes(manifest.read_bytes())
                source_units, target_units = [harness, source], [harness, target]
                effective_harness_digest = harness_digest
                effective_manifest_digest = harness_manifest_digest
            else:
                main_binding = json.dumps({
                    "schemaVersion": "riscv2x86.main-entry-harness.v1",
                    "sourceDigest": config["sourceDigest"],
                    "targetDigest": config["targetDigest"],
                }, sort_keys=True, separators=(",", ":"))
                effective_harness_digest = "sha256:" + sha256(main_binding.encode()).hexdigest()
                effective_manifest_digest = effective_harness_digest
            dependencies = resolve_runtime_contracts((translation.runtime_contract_id,))
            runtime_includes = tuple("-I" + item for item in dependencies.include_directories)
            source_exe, target_exe = work / "source.rv64", work / "target.x86_64"
            binding=config.get('executionEnvironment')
            source_compiler='riscv64-linux-gnu-gcc'
            if binding is not None:
                from .semantic_content import semantic_identity
                from .time_trace_harness import digest
                from .local_sync_environment import environment_id
                environment=kwargs.get('target_environment')
                actual_id=environment.get('environmentId') if isinstance(environment,dict) else getattr(environment,'environment_id',None)
                if (binding.get('environmentProfileIdentity')!=semantic_identity({k:v for k,v in binding.items() if k!='environmentProfileIdentity'})
                        or actual_id!=environment_id(binding)
                        or config['qemuBinary']!=binding['sourceRunnerCommand'][0]
                        or digest(binding['sourceRunnerCommand'][0])!=binding['sourceBinaryDigest']
                        or digest(binding['sourceCompiler'])!=binding['sourceCompilerDigest']):
                    raise ValueError('ISS_L1_EXECUTION_ENVIRONMENT_MISMATCH')
                source_compiler=binding['sourceCompiler']
            from .project_validation_operation import active
            project=active()
            if project is not None:
                from .project_artifact_build import build_driver
                source_build=build_driver(project,'source',source_units,source_exe,timeout=timeout)
                target_build=build_driver(project,'target',target_units,target_exe,
                    libraries=dependencies.library_paths,include_directories=dependencies.include_directories,timeout=timeout)
            else:
                source_build = _run((source_compiler, "-std=gnu11", "-O2", "-Wall",
                                     "-Wextra", "-Werror", "-march=rv64gc", "-mabi=lp64d",
                                     "-static", *(str(item) for item in source_units),
                                     "-o", str(source_exe)), work, timeout)
                target_build = _run(("gcc", "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                                     *runtime_includes, *(str(item) for item in target_units),
                                     *dependencies.library_paths, "-o", str(target_exe)),
                                    work, timeout)
            if source_build.returncode or target_build.returncode:
                detail = {"sourceBuild": source_build.stderr, "targetBuild": target_build.stderr}
                return ValidationLayerResult(ValidationLevel.L1, ValidationStatus.INCONCLUSIVE,
                                             _evidence(detail), json.dumps(detail, sort_keys=True))
            source_command=(str(config['qemuBinary']),str(source_exe))
            target_command=(str(target_exe),)
            if binding is not None:
                taskset=shutil.which('taskset')
                if not taskset or any(binding[side+'Cpu'] not in os.sched_getaffinity(0) for side in ('source','target')):
                    raise ValueError('ISS_L1_AFFINITY_UNAVAILABLE')
                source_command=(taskset,'--cpu-list',str(binding['sourceCpu']),*binding['sourceRunnerCommand'],str(source_exe))
                target_command=(taskset,'--cpu-list',str(binding['targetCpu']),str(target_exe))
            left = _run(source_command, work, timeout)
            right = _run(target_command, work, timeout)
            if binding is not None and (digest(binding['sourceRunnerCommand'][0])!=binding['sourceBinaryDigest']
                    or digest(binding['sourceCompiler'])!=binding['sourceCompilerDigest']):
                raise ValueError('ISS_L1_EXECUTION_TOOL_CHANGED')
            source_observation = {"exitCode": left.returncode,
                                  "stdout": left.stdout, "stderr": left.stderr}
            target_observation = {"exitCode": right.returncode,
                                  "stdout": right.stdout, "stderr": right.stderr}
            if mode == "memory-object-functions":
                source_observation["memoryObjects"] = _memory_object_observations(left.stdout, multi_object=any(len(f.get('pointerParameters',[]))>1 for f in functions))
                target_observation["memoryObjects"] = _memory_object_observations(right.stdout, multi_object=any(len(f.get('pointerParameters',[]))>1 for f in functions))
            effective_contract = observation_contract
            effective_dimensions = dimensions
            effective_limitations = limitations
            counter_source = counter_target = None
            relation_source = relation_target = None
            if counter_contract is not None and counter_return_semantics == "direct":
                counter_source = _counter_domain_observation(left.stdout)
                counter_target = _counter_domain_observation(right.stdout)
                source_observation["counterDomain"] = counter_source
                target_observation["counterDomain"] = counter_target
                effective_contract = counter_contract
                effective_dimensions = [
                    "counter_monotonicity", "counter_progress", "exit_code",
                    "stderr", "termination",
                ]
                effective_limitations = sorted(set(limitations) | {
                    "absolute-counter-values-not-cross-isa-comparable",
                    "counter-epoch-frequency-resolution-and-rollover-not-equated",
                })
            elif counter_contract is not None and counter_return_semantics == "relational":
                relation_source = _counter_relation_observation(left.stdout)
                relation_target = _counter_relation_observation(right.stdout)
                source_observation["counterRelation"] = relation_source
                target_observation["counterRelation"] = relation_target
                effective_contract = counter_contract.replace("observation.v1", "relation-result.v1")
                effective_dimensions = ["declared_relation_result", "exit_code", "stderr",
                                        "termination"]
                effective_limitations = sorted(set(limitations) | {
                    "internal-counter-values-not-observed-by-relational-l1",
                    "counter-epoch-frequency-resolution-and-rollover-not-equated",
                })
            observation = {"schemaVersion": "riscv2x86.auto-l1-observation.v1",
                           "mode": mode, "seed": seed, "inputDomain": input_domain_id,
                           "configuredObservationContract": observation_contract,
                           "observationContract": effective_contract,
                           "observableDimensions": effective_dimensions,
                           "semanticLimitations": effective_limitations,
                           "harnessDigest": effective_harness_digest,
                           "harnessManifestDigest": effective_manifest_digest,
                           "source": source_observation,
                           "target": target_observation}
            if binding is not None:
                observation.update(executionEnvironment=binding,environmentId=environment_id(binding),
                    actualCommands={'source':list(source_command),'target':list(target_command)},
                    executableDigests={'source':digest(source_exe),'target':digest(target_exe)})
            (replay / "l1-observation.json").write_text(
                json.dumps(observation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            generated_harness_completed = (
                mode == "main" or (left.returncode == 0 and right.returncode == 0)
            )
            memory_observations_complete = (
                mode != "memory-object-functions"
                or (bool(source_observation.get("memoryObjects"))
                    and bool(target_observation.get("memoryObjects")))
            )
            if counter_contract is not None and counter_return_semantics == "direct":
                counter_complete = counter_source is not None and counter_target is not None
                adapter_unavailable = bool(
                    counter_complete
                    and ((counter_source["first"] == counter_source["last"] == 0)
                         or (counter_target["first"] == counter_target["last"] == 0))
                )
                relation_holds = bool(
                    counter_complete
                    and counter_source["samples"] == counter_target["samples"] == 16
                    and counter_source["function"] == counter_target["function"]
                    and counter_source["monotonic"] and counter_target["monotonic"]
                    and counter_source["advanced"] and counter_target["advanced"]
                    and left.returncode == right.returncode == 0
                    and left.stderr == right.stderr == ""
                )
                status = (ValidationStatus.INCONCLUSIVE if adapter_unavailable
                          else ValidationStatus.VERIFIED if relation_holds
                          else ValidationStatus.FAILED)
            elif counter_contract is not None and counter_return_semantics == "relational":
                relation_complete = relation_source is not None and relation_target is not None
                relation_holds = bool(
                    relation_complete
                    and relation_source["samples"] == relation_target["samples"] == 16
                    and relation_source["function"] == relation_target["function"]
                    and relation_source["booleanResults"]
                    and relation_target["booleanResults"]
                    and relation_source["trueCount"] == relation_target["trueCount"] == 16
                    and left.returncode == right.returncode == 0
                    and left.stderr == right.stderr == ""
                )
                status = (ValidationStatus.INCONCLUSIVE if not relation_complete
                          else ValidationStatus.VERIFIED if relation_holds
                          else ValidationStatus.FAILED)
            else:
                status = (ValidationStatus.VERIFIED
                          if generated_harness_completed and memory_observations_complete
                          and source_observation == target_observation
                          else ValidationStatus.FAILED)
            return ValidationLayerResult(ValidationLevel.L1, status,
                                         _evidence(observation), json.dumps(observation, sort_keys=True))
        except subprocess.TimeoutExpired as exc:
            return ValidationLayerResult(ValidationLevel.L1, ValidationStatus.INCONCLUSIVE,
                                         detail="automatic L1 timeout: " + str(exc))
        except (OSError, ValueError) as exc:
            return ValidationLayerResult(ValidationLevel.L1, ValidationStatus.INCONCLUSIVE,
                                         detail=f"automatic L1 unavailable: {type(exc).__name__}: {exc}")
    return validate

