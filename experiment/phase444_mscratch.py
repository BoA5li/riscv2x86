"""Single-hart RV64 scratch experiment. Independent observation, no publication or batch verdict."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

from riscv2x86_py import csr_state_contract as state
from riscv2x86_py.candidate_materialization import materialize_candidate_tree
from riscv2x86_py.csr_architecture_profile import TEMPLATE_SCHEMA, content_identity
from riscv2x86_py.csr_metadata_ingress import decode_csr_instruction
from riscv2x86_py.csr_runtime_approval import validate_csr_runtime_approval
from riscv2x86_py.csr_runtime_shell import AUTOMATIC_RUNTIME_BUILD_CONTRACT
from riscv2x86_py.privileged_execution_sidecar import (
    PRIVILEGED_EXECUTION_SIDECAR_SCHEMA_V2, privileged_execution_sidecar_from_dict)
from riscv2x86_py.production_target_environment import production_target_environment
from riscv2x86_py.semantic_content import semantic_identity

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "runtime"
SYSTEM = RUNTIME / "system"
CORPUS = ROOT / "experiment/corpus/rv64-semantic-corpus-400.zip"
CSR = "riscv.csr.mscratch"
INITIALS = (0x8123456789abcdef, 0x8123456789abcdee)
VALUES = [0, 0x55555555aaaaaaaa, 1, 0x8000000000000000, (1 << 64) - 1]
EXTENSIONS = ["a", "c", "i", "m", "zicsr"]


def digest(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, data):
    path.write_text(json.dumps(data, indent=2))
    return path


def contracts(folder, finding, backend, initial):
    join, = [d["inputsPayload"] for d in finding["routeAuthorityDiagnostics"]
             if d["reasonCode"] == "CSR_COMPILER_JOIN_COMPLETE" and d["accepted"]]
    fid = join["fragmentId"]
    decoded = decode_csr_instruction(bytes.fromhex(finding["machineCodeHex"]))
    kind = decoded.opcode_kind.value
    operation = {"csrrw": "write", "csrrs": "set_bits", "csrrc": "clear_bits"}[kind.removesuffix("i")]
    if decoded.csr_numeric_address != 0x340 or not decoded.complete:
        raise ValueError("Outside the reviewed scratch domain")
    profile = "riscv_machine_firmware"
    row = dict(fragmentId=fid, sourcePrivilegeSpecVersion="1.12", sourceIsaExtensions=EXTENSIONS,
        initialPrivilegeMode="m", sourceExecutionProfile=profile, targetExecutionMode="virtualized_runtime",
        csrAccessPolicy=dict(policyId="scratch-only", readableCsrIds=[CSR], writableCsrIds=[CSR],
                             unknownAccess="trap", complete=True),
        delegationModel=dict(modelId="no-delegation", exceptionDelegationComplete=True,
            interruptDelegationComplete=True, delegatedExceptionCauses=[], delegatedInterruptCauses=[], complete=True),
        interruptModel=dict(modelId="interrupts-disabled", enableStateComplete=True, pendingStateComplete=True,
                            priorityModelId="virt", externallyInterruptible=False, complete=True),
        virtualMemoryModel=dict(modelId="bare", addressTranslationEnabled=False, translationMode="bare", complete=True),
        trapHandlerBinding=dict(bindingId="fail-stop", handlerIdentity=backend, trapAbiContractId="virt-m",
                                continuationModelId="no-return", complete=True),
        addressSpaceIdentity=dict(identity="bare-virt", processOrGuestId=backend, lifetimeModelId="boot",
                                  sharedWithTargetRuntime=False, complete=True),
        osOrRuntimeIdentity="virt-bare", kernelOrVmmVersion=backend, targetCpuFeatureProfileId="sysv-amd64",
        targetRuntimeContractSetId=state.ABI, complete=True, missingFactCodes=[])
    side = dict(schemaVersion=PRIVILEGED_EXECUTION_SIDECAR_SCHEMA_V2,
                provenance="explicit-single-hart-experiment", fragments=[row])
    facts = privileged_execution_sidecar_from_dict(side).facts_for(fid)
    obj = "hart0.mscratch"
    scope = dict(schemaVersion=state.SCHEMA, targetStateObjectId=obj, stateLifetimeId="boot",
        initialStateIdentity=semantic_identity({CSR: initial}), sourceExecutionIdentity=semantic_identity(facts),
        targetEnvironmentIdentity=semantic_identity(production_target_environment()),
        ownership="one-logical-hart-per-bound-thread", concurrency="single-owner-no-concurrent-access",
        contextAbi=state.ABI, contextExpression=state.CONTEXT_EXPRESSION)
    scope["contractIdentity"] = content_identity(scope)
    mapping = dict(sourceEffectId=join["sourceEffectId"], sourceCsrId=CSR, targetStateObjectId=obj,
        targetOperationId=operation, stateLifetimeId="boot", readResultMapping="result",
        writeValueMapping=None if kind.endswith("i") else "argument", fieldMappings=[CSR+".value"],
        oldNewStateRelationId="scratch-rmw", accessPolicyMappingId="scratch-only", deniedAccessTrapMappingId=None,
        sideEffectMappingIds=[], orderingRelationId="single-hart-program-order")
    recipe = dict(recipeId="scratch."+operation, callableIdentifier="rv2x86_csr_"+operation+"_checked_v1",
        csrToken="832", contextExpression=state.CONTEXT_EXPRESSION, inputExpression=None,
        outputExpression=finding["fragment"]["outputs"][0]["exprText"],
        requiredHeader="riscv2x86_csr_runtime.h", requiredLibrary="libriscv2x86_runtime",
        runtimeVersion="v1", trapResultPolicy="no-trap-observation", approved=True)
    env = dict(schemaVersion="riscv2x86.csr-environment-contract.v2", semanticFamily="logical_csr_state",
        sourceDigest=finding["sourceDigest"], fragmentId=fid, relationKind="architectural-equivalence",
        runtimeRegistry=dict(registryVersion="scratch.v1", runtimeVersion="v1", executionProfile=profile,
            shellTransportable=True, externalStateComplete=True, mapping=mapping, stateContract=scope),
        rendererRegistry=dict(registryVersion="scratch.v1", targetOperationId=operation, recipe=recipe))
    env["contractIdentity"] = content_identity(env)
    return save(folder/"execution.json", side), save(folder/"environment.json", env)


DRIVER = r"""
typedef unsigned long U;
extern U probe_0(U,U,U*);
static const U inputs[]={INPUT_VALUES};
#ifdef SOURCE
static void emit(char c){
    volatile unsigned char *uart=(volatile unsigned char *)0x10000000UL;
    while (!(uart[5]&32)) {}
    *uart=c;
}
static void finish(unsigned code){
    *(volatile unsigned *)0x100000UL=code;
    for (;;) {}
}
void __rv2x86_kernel_trap(void){finish(0x3333);}
void __rv2x86_kernel_main(void){
    U initial=INITIAL_VALUE;
    __asm__ volatile("csrci mstatus,8; csrw mscratch,%0"::"r"(initial):"memory");
#else
#include <stdio.h>
#include "riscv2x86_csr_runtime.h"
static void emit(char c){putchar(c);}
int main(void){
    struct rv2x86_csr_context ctx={0};
    ctx.version=1;ctx.profile=RV2X86_CSR_SCRATCH_PROFILE_V1;
    ctx.values[832]=INITIAL_VALUE;
    rv2x86_csr_bind_context_v1(&ctx);
#endif
    for(unsigned i=0;i<sizeof(inputs)/sizeof(inputs[0]);++i){
        U old=probe_0(inputs[i],0,0),after;
#ifdef SOURCE
        __asm__ volatile("csrr %0,mscratch":"=r"(after)::"memory");
#else
        after=ctx.values[832];
#endif
        for(int j=60;j>=0;j-=4) emit("0123456789abcdef"[(old>>j)&15]);
        emit(' ');
        for(int j=60;j>=0;j-=4) emit("0123456789abcdef"[(after>>j)&15]);
        emit(10);
    }
#ifdef SOURCE
    finish(0x5555);
#else
    rv2x86_csr_unbind_context_v1(&ctx);
    return 0;
#endif
}
"""


def run(folder, name, argv, allowed=(0,)):
    cmd = list(map(str, argv))
    save(folder/(name+".argv.json"), cmd)
    with (folder/(name+".stdout")).open("wb") as out, (folder/(name+".stderr")).open("wb") as err:
        rc = subprocess.run(cmd, stdout=out, stderr=err, timeout=180).returncode
    if rc not in allowed:
        raise RuntimeError(f"{folder}/{name} exited {rc}")
    return (folder/(name+".stdout")).read_bytes()


def trial(folder, source, frontend, tools, initial):
    cc, qemu = tools/"riscv64-unknown-elf-gcc", tools/"qemu-system-riscv64"
    driver = folder/"driver.c"
    driver.write_text(DRIVER.replace("INITIAL_VALUE",hex(initial)+"UL").replace(
        "INPUT_VALUES", ",".join(hex(x)+"UL" for x in VALUES)))
    elf = folder/"source.elf"
    run(folder,"build-source",[cc,"-O2","-march=rv64imac","-mabi=lp64","-mcmodel=medany",
        "-ffreestanding","-nostdlib","-fno-lto","-DSOURCE","-T",SYSTEM/"controlled_system.ld",
        SYSTEM/"controlled_system_boot.S",driver,source,"-o",elf])
    run(folder,"disassembly",[tools/"riscv64-unknown-elf-objdump","-dr","-M","no-aliases",elf])
    observed = run(folder,"source",[qemu,"-machine","virt","-smp","1","-bios","none","-kernel",elf,
        "-display","none","-monitor","none","-serial","stdio","-no-reboot"])
    template = dict(schemaVersion=TEMPLATE_SCHEMA, privilegeSpecVersion="riscv-privileged-1.12",
                    xlenBits=64,extensions=EXTENSIONS)
    template["templateIdentity"] = content_identity(template)
    command = [sys.executable,"-m","riscv2x86_py.automatic_translation_command","--frontend",frontend,
        "--source",source,"--source-root",source.parent,"--csr-target-build-contract",AUTOMATIC_RUNTIME_BUILD_CONTRACT,
        "--csr-architecture-template",save(folder/"template.json",template)]
    preliminary = folder/"static"/"translated_report.json"
    preliminary.parent.mkdir()
    run(folder,"static",command+["--report",preliminary],(0,1))
    finding, = json.loads(preliminary.read_text())["findings"]
    if finding["translationOutcome"] != "needs_route" or "CSR_EXECUTION_FACTS_INCOMPLETE" not in finding["translationReasonCodes"]:
        raise ValueError("Unexpected undeclared execution disposition")
    backend = semantic_identity(dict(elf=digest(elf),qemu=digest(qemu),cc=digest(cc)))
    execution, environment = contracts(folder,finding,backend,initial)
    report = folder/"bound"/"translated_report.json"
    report.parent.mkdir()
    run(folder,"bound",command+["--report",report,"--csr-execution-binding",execution,digest(execution),
                                "--csr-environment-contract",environment],(0,1))
    return compare(folder,source,report,driver,observed,initial)


def compare(folder, source, report, driver, observed, initial):
    finding, = json.loads(report.read_text())["findings"]
    if finding["translationOutcome"] != "emitted" or finding["sourceDigest"] != digest(source):
        raise ValueError(finding["translationReasonCodes"])
    validate_csr_runtime_approval(finding["approvalArtifact"], finding["fragment"],
                                  finding["translationAttemptArtifact"]["candidateReplacement"])
    stage = folder/"target"
    materialize_candidate_tree(source_root=source.parent, staging_root=stage, translated_report=report,
        attempt_archive=str(report)+".attempts.json",manifest_output=folder/"candidate.json")
    exe = folder/"native"
    run(folder,"build-target",["gcc","-O2","-fno-lto","-I",RUNTIME/"include",driver,stage/source.name,
        RUNTIME/"riscv2x86_csr_runtime.c","-o",exe])
    actual = run(folder,"native",[exe])
    if actual != observed or len(actual.splitlines()) != len(VALUES):
        raise ValueError("Scratch observations differ or are incomplete")
    kind = decode_csr_instruction(bytes.fromhex(finding["machineCodeHex"]))
    previous = initial
    for line, value in zip(actual.splitlines(), VALUES):
        old, after = (int(x,16) for x in line.split())
        if old != previous:
            raise ValueError("Old state mismatch")
        operand = value if kind.zimm5 is None else kind.zimm5
        expected = {"csrrw": operand, "csrrs": old | operand, "csrrc": old & ~operand}
        if after != expected[kind.opcode_kind.value.removesuffix("i")]:
            raise ValueError("Scratch state update mismatch")
        previous = after
    return dict(source=digest(source), report=digest(report), observations=actual.decode().splitlines())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("frontend", type=Path)
    parser.add_argument("tools", type=Path)
    args = parser.parse_args()
    root = args.out.resolve()
    if digest(CORPUS) != "sha256:aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e":
        raise ValueError("Unexpected corpus")
    summary = {"scope":"controlled scratch differential only", "matched":{}, "errors":{}}
    with zipfile.ZipFile(CORPUS) as archive:
        for i in range(141,147):
            name = f"case_{i}"
            folder = root/name
            src = folder/"input"/(name+".c")
            src.parent.mkdir(parents=True)
            src.write_bytes(archive.read("rv64-semantic-corpus-400/seeds/"+src.name))
            try:
                runs = []
                for initial in INITIALS:
                    work = folder / hex(initial)
                    work.mkdir()
                    runs.append(trial(work,src,args.frontend.resolve(),args.tools.resolve(),initial))
                summary["matched"][name] = runs
                print(name,"matched",flush=True)
            except Exception as exc:
                summary["errors"][name] = repr(exc)
                print(name,repr(exc),flush=True)
            save(root/"scratch-summary.json",summary)
    return int(bool(summary["errors"]))


if __name__ == "__main__":
    sys.exit(main())
