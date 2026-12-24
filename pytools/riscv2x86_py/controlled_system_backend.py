"""Explicit single-hart QEMU-system M-mode backend and native logical adapter.

Scope: one operand-free SYSTEM fragment in a checked entry, RV64I+Zicsr, bare addressing,
M-mode ECALL return or WFI with MTIP already pending and global MIE clear.
Not Linux user-mode, future-event liveness, or microarchitecture equivalence.
"""
import argparse
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from .semantic_content import semantic_identity
from .system_instruction_ingress import PROFILE,digest

BASE='b67b00e6b4c7831a3f5bc684bc0df7a9bfd1bd56'
QEMU_VERSION = '7.2.0'
LEGACY_SCHEMA='riscv2x86.controlled-system-backend.v1'
SCHEMA='riscv2x86.controlled-system-backend.v2'
CPU_PROFILE='rv64,priv_spec=v1.12.0'
FILES=('controlled_system.h','controlled_system.c','controlled_system_boot.S',
       'controlled_system.ld','controlled_system_kernel.c')
ROOT=Path(__file__).resolve().parents[2]/'runtime/system'
# Reviewed together with the bounded predicates in controlled_system_contract:
# full integer trap save/restore + mepc advance/MRET; MTIP pending before WFI;
# private observer transport; x86 adapter updates the corresponding logical state.
# A changed implementation requires a new mechanism review, not just a rehash.
REVIEWED_IMPLEMENTATION='sha256:9890c66f75dfe41075c9a272199b22a1e3b80be6d0df8ed3e8ae5bc64e0e4be0'
_REBUILT_LIBRARIES=set()
_CHECKED_QEMU_BINARIES=set()


def checked(command, *, cwd=None, log=None, timeout=3600):
    from .system_build_profile import run_command
    record=run_command(command,cwd=cwd,log=log,timeout=timeout)
    return subprocess.CompletedProcess(command,record['returnCode'],record['stdout'],record['stderr'])


def executable(value):
    path=Path(shutil.which(str(value)) or str(value)).absolute()
    if not path.is_file() or not os.access(path,os.X_OK):raise ValueError('SYSTEM_TOOL_UNAVAILABLE:'+str(path))
    return str(path)


def implementation_identity():
    actual=semantic_identity({name:digest((ROOT/name).read_bytes()) for name in FILES})
    if actual!=REVIEWED_IMPLEMENTATION:raise ValueError('SYSTEM_BACKEND_IMPLEMENTATION_NOT_REVIEWED')
    return actual


def check_qemu_system_version(output):
    """Accept a bare release or a whitespace-separated build description."""
    from .system_build_profile import SystemBuildError
    line = output.partition('\n')[0].removesuffix('\r')
    match = re.fullmatch(
        r'QEMU emulator version ([0-9]+\.[0-9]+\.[0-9]+)(?:[ \t]+[^\r\n]*)?', line)
    observed = match.group(1) if match else None
    if observed != QEMU_VERSION:
        reason = ('SYSTEM_BACKEND_QEMU_SYSTEM_VERSION_MISMATCH' if match
                  else 'SYSTEM_BACKEND_QEMU_VERSION_INVALID')
        raise SystemBuildError(reason, {
            'reasonCode': reason, 'expectedVersion': QEMU_VERSION,
            'observedVersion': observed, 'rawVersionLine': line[:512],
        })


def validate_backend(path, *, check_build_profile=True):
    path=Path(path).resolve();value=json.loads(path.read_text())
    fields={'schemaVersion','profile','baseCommit','implementationIdentity','implementationDirectory',
        'qemuBinary','qemuBinaryDigest','sourceCompiler','sourceCompilerDigest','sourceMarch','targetCompiler',
        'targetCompilerDigest','runtimeLibrary','runtimeLibraryDigest','buildIdentity','backendIdentity'}
    if isinstance(value,dict) and value.get('schemaVersion')==SCHEMA: fields.add('buildProfile')
    if not isinstance(value,dict) or set(value)!=fields or value['schemaVersion'] not in (SCHEMA,LEGACY_SCHEMA) or value['profile']!=PROFILE or value['baseCommit']!=BASE:
        raise ValueError('SYSTEM_BACKEND_SCHEMA_INVALID')
    if semantic_identity({k:v for k,v in value.items() if k!='backendIdentity'})!=value['backendIdentity']:
        raise ValueError('SYSTEM_BACKEND_IDENTITY_MISMATCH')
    if value['sourceMarch'] not in ('rv64i_zicsr','rv64i'):raise ValueError('SYSTEM_BACKEND_SOURCE_ISA_INVALID')
    if value['implementationIdentity']!=implementation_identity():raise ValueError('SYSTEM_BACKEND_IMPLEMENTATION_CHANGED')
    implementation=Path(value['implementationDirectory'])
    for name in FILES:
        if digest((implementation/name).read_bytes())!=digest((ROOT/name).read_bytes()):
            raise ValueError('SYSTEM_BACKEND_IMPLEMENTATION_COPY_CHANGED')
    for key in ('qemuBinary','sourceCompiler','targetCompiler','runtimeLibrary'):
        actual=Path(value[key])
        if not actual.is_file() or digest(actual.read_bytes())!=value[key+'Digest']:
            raise ValueError('SYSTEM_BACKEND_ARTIFACT_CHANGED:'+key)
    if value['qemuBinaryDigest'] not in _CHECKED_QEMU_BINARIES:
        version=checked([value['qemuBinary'],'--version'],timeout=30).stdout
        check_qemu_system_version(version)
        _CHECKED_QEMU_BINARIES.add(value['qemuBinaryDigest'])
    # Reproduce the target archive from the pinned implementation, rather than
    # treating an arbitrary library digest as evidence of its source semantics.
    key=(value['implementationIdentity'],value['targetCompilerDigest'],value['runtimeLibraryDigest'])
    if key not in _REBUILT_LIBRARIES:
        with tempfile.TemporaryDirectory(prefix='rv2x86-system-runtime-rebuild-') as temp:
            obj=Path(temp)/'controlled_system.o';library=Path(temp)/'libcontrolled_system.a'
            checked([value['targetCompiler'],'-std=gnu11','-O2','-Wall','-Wextra','-Werror','-fPIC','-c',
                str(implementation/'controlled_system.c'),'-I',str(implementation),'-o',str(obj)],timeout=120)
            checked([executable('ar'),'rcs',str(library),str(obj)],timeout=120)
            if digest(library.read_bytes())!=value['runtimeLibraryDigest']:
                raise ValueError('SYSTEM_BACKEND_RUNTIME_REBUILD_MISMATCH')
        _REBUILT_LIBRARIES.add(key)
    if value['schemaVersion']==SCHEMA and check_build_profile:
        from .system_build_profile import validate_profile
        validate_profile(value['buildProfile'],value)
    return value


def require_build_profile(value):
    if value['schemaVersion']!=SCHEMA:
        raise ValueError('SYSTEM_BUILD_PROFILE_REQUIRED:run controlled_system_backend upgrade-backend')
    return value['buildProfile']


def prepare_build_profile(value, output):
    from .system_build_profile import probe_profile
    output=Path(output);status_path=output/'build-profile-status.json'
    status={'stage':'build-profile','status':'running','semanticApproval':False}
    status_path.write_text(json.dumps(status,indent=2)+'\n')
    try:
        profile=probe_profile(value,output/'build-profile')
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        status.update(status='failed',detail=str(exc),diagnostic=getattr(exc,'diagnostic',None))
        status_path.write_text(json.dumps(status,indent=2)+'\n')
        raise
    status.update(status='complete',profileIdentity=profile['profileIdentity'],buildCount=len(profile['records']))
    status_path.write_text(json.dumps(status,indent=2)+'\n')
    return profile


def upgrade_backend(backend_path, output):
    # Preserve and validate the existing QEMU/runtime; only reprobe build inputs.
    value=validate_backend(backend_path,check_build_profile=False)
    output=Path(output).resolve()
    if output.exists(): raise ValueError('SYSTEM_BACKEND_OUTPUT_EXISTS')
    output.mkdir(parents=True)
    profile=prepare_build_profile(value,output)
    value=dict(value,schemaVersion=SCHEMA,buildProfile=profile)
    value['buildIdentity']=semantic_identity({'previousBuildIdentity':value['buildIdentity'],
        'buildProfileIdentity':profile['profileIdentity']})
    value.pop('backendIdentity')
    value['backendIdentity']=semantic_identity(value)
    manifest=output/'backend.json';manifest.write_text(json.dumps(value,indent=2)+'\n')
    validate_backend(manifest)
    return {'backendPath':str(manifest),'backendIdentity':value['backendIdentity'],'semanticApproval':False}


def build(source,output,*,source_compiler='riscv64-linux-gnu-gcc',target_compiler='gcc',jobs=2):
    source=Path(source).resolve();output=Path(output).resolve()
    if output.exists():raise ValueError('SYSTEM_BACKEND_OUTPUT_EXISTS')
    if type(jobs) is not int or jobs<1:raise ValueError('SYSTEM_BACKEND_JOBS_INVALID')
    cc=executable(source_compiler);target=executable(target_compiler);ar=executable('ar')
    if checked(['git','-C',str(source),'rev-parse','HEAD']).stdout.strip()!=BASE:
        raise ValueError('SYSTEM_BACKEND_QEMU_BASE_UNSUPPORTED')
    output.mkdir(parents=True);steps=[]
    probe=output/'csr-probe.c';probe.write_text('void probe(void){__asm__ volatile("csrr t0, mstatus" ::: "t0");}\n')
    march=None
    for spelling in ('rv64i_zicsr','rv64i'):
        result=subprocess.run([cc,'-march='+spelling,'-mabi=lp64','-c',str(probe),'-o',str(output/'csr-probe.o')],capture_output=True,text=True,check=False)
        (output/('probe-'+spelling+'.log')).write_text(result.stdout+result.stderr)
        if result.returncode==0: march=spelling;break
    if march is None:raise ValueError('SYSTEM_BACKEND_SOURCE_CSR_ASSEMBLER_UNAVAILABLE')
    def run(stage,command,cwd=None):
        try:
            result=checked(command,cwd=cwd,log=output/(stage+'.log'))
            steps.append({'stage':stage,'command':command,'returnCode':result.returncode})
        except Exception as exc:
            diagnostic=getattr(exc,'diagnostic',{})
            steps.append({'stage':stage,'command':command,'returnCode':diagnostic.get('returnCode'),
                'timedOut':diagnostic.get('timedOut',False)});raise
        finally:
            (output/'build-status.json').write_text(json.dumps({'steps':steps,'semanticApproval':False},indent=2)+'\n')
    implementation=output/'implementation';implementation.mkdir()
    for name in FILES:shutil.copyfile(ROOT/name,implementation/name)
    obj=implementation/'controlled_system.o';library=implementation/'libcontrolled_system.a'
    run('target-runtime',[target,'-std=gnu11','-O2','-Wall','-Wextra','-Werror','-fPIC','-c',
        str(implementation/'controlled_system.c'),'-I',str(implementation),'-o',str(obj)])
    run('target-archive',[ar,'rcs',str(library),str(obj)])
    profile=prepare_build_profile({'sourceCompiler':cc,'targetCompiler':target,'sourceMarch':march,
        'implementationDirectory':str(implementation),'runtimeLibrary':str(library),
        'implementationIdentity':implementation_identity()},output)
    work=output/'source'
    run('worktree',['git','-C',str(source),'worktree','add','--detach',str(work),BASE])
    run('submodules',['git','-C',str(work),'submodule','update','--init','meson','dtc','ui/keycodemapdb'])
    build_dir=output/'build';build_dir.mkdir()
    run('configure',[str(work/'configure'),'--target-list=riscv64-softmmu','--disable-user',
        '--disable-docs','--disable-werror','--disable-gtk','--disable-sdl','--disable-vnc'],cwd=build_dir)
    run('compile',['make','-j'+str(jobs)],cwd=build_dir)
    binary=build_dir/'qemu-system-riscv64'
    run('version',[str(binary),'--version'])
    value={'schemaVersion':SCHEMA,'profile':PROFILE,'baseCommit':BASE,
        'implementationIdentity':implementation_identity(),'implementationDirectory':str(implementation),'buildProfile':profile,
        'qemuBinary':str(binary),'qemuBinaryDigest':digest(binary.read_bytes()),
        'sourceCompiler':cc,'sourceCompilerDigest':digest(Path(cc).read_bytes()),'sourceMarch':march,
        'targetCompiler':target,'targetCompilerDigest':digest(Path(target).read_bytes()),
        'runtimeLibrary':str(library),'runtimeLibraryDigest':digest(library.read_bytes()),
        'buildIdentity':semantic_identity({'steps':steps,'configurationDigest':digest((build_dir/'config-host.mak').read_bytes()),
            'implementationIdentity':implementation_identity(),'buildProfileIdentity':profile['profileIdentity']})}
    value['backendIdentity']=semantic_identity(value)
    manifest=output/'backend.json';manifest.write_text(json.dumps(value,indent=2)+'\n')
    validate_backend(manifest)
    return {'backendPath':str(manifest),'backendIdentity':value['backendIdentity'],'semanticApproval':False}


def build_program(*,backend_path,side,source,symbol,operation,output,optimization='-O0',observer_abi=None):
    value=validate_backend(backend_path);output=Path(output).resolve();source=Path(source).resolve()
    if side not in ('source','target') or operation not in ('ecall','wfi') or optimization not in ('-O0','-O2','-O3'):
        raise ValueError('SYSTEM_BUILD_PROFILE_INVALID')
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',symbol) or symbol=='main' or symbol.startswith('__rv2x86_'):
        raise ValueError('SYSTEM_BUILD_SYMBOL_INVALID')
    if output.exists():raise ValueError('SYSTEM_PROGRAM_OUTPUT_EXISTS')
    from .system_build_profile import compile_program
    if side=='source':
        mode=require_build_profile(value)['relaxMode']
    else:
        mode=value.get('buildProfile',{}).get('relaxMode','assembler-norelax')
    record=compile_program(value,side=side,source=source,symbol=symbol,operation=operation,
        output=output,optimization=optimization,relax_mode=mode,observer_abi=observer_abi)
    record['backendIdentity']=value['backendIdentity']
    if 'buildProfile' in value: record['buildProfileIdentity']=value['buildProfile']['profileIdentity']
    output.with_name(output.name+'.build.json').write_text(json.dumps(record,indent=2)+'\n')
    return record


def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('backend');b.add_argument('--qemu-source',required=True,type=Path);b.add_argument('--output',required=True,type=Path)
    b.add_argument('--jobs',type=int,default=2);b.add_argument('--source-compiler',default='riscv64-linux-gnu-gcc');b.add_argument('--target-compiler',default='gcc')
    u=sub.add_parser('upgrade-backend');u.add_argument('--backend',required=True,type=Path);u.add_argument('--output',required=True,type=Path)
    r=sub.add_parser('program')
    for key in ('backend','source','output'):r.add_argument('--'+key,required=True,type=Path)
    r.add_argument('--side',choices=('source','target'),required=True);r.add_argument('--symbol',required=True)
    r.add_argument('--observer-abi',type=json.loads)
    r.add_argument('--operation',choices=('ecall','wfi'),required=True)
    a=p.parse_args()
    try:
        if a.action=='upgrade-backend':
            print(json.dumps(upgrade_backend(a.backend,a.output)));return 0
        result=build(a.qemu_source,a.output,source_compiler=a.source_compiler,target_compiler=a.target_compiler,jobs=a.jobs) if a.action=='backend' else build_program(
            backend_path=a.backend,side=a.side,source=a.source,symbol=a.symbol,operation=a.operation,output=a.output,observer_abi=a.observer_abi)
        print(json.dumps(result));return 0
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print(json.dumps({'failureStage':'controlled_system_build','detail':str(exc),
            'diagnostic':getattr(exc,'diagnostic',None),'semanticApproval':False}));return 2


if __name__=='__main__':raise SystemExit(main())
