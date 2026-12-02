"""Actual ELF relocations plus synthetic RV relaxation counterexamples."""
from copy import deepcopy
from pathlib import Path
import shutil
import struct
import subprocess
import pytest
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import program_machine_inventory as m
from riscv2x86_py.native_l1_function_proofs import object_origin
from riscv2x86_py.l1_machine_relation import Unsupported
from .test_program_machine_inventory import binary


def test_real_plt_reference_is_checked_without_granting_callee_effects(binary):
    facts=m._derive_declared_region(binary.read_bytes(),'sample')
    result=object_origin(d.snapshot(binary.with_suffix('.o')),facts,d.snapshot(binary))
    certificate=result['correspondence']
    assert certificate['relocationChecks']
    assert not certificate['runtimeBindingVerified'] and not certificate['calleeEffectsVerified']
    assert certificate['objectBytes']==certificate['linkedBytes']


def test_actual_pc_relative_merge_string_origin(tmp_path):
    cc=shutil.which('gcc')
    if not cc:pytest.skip('native GCC required')
    source=tmp_path/'code.S';obj=tmp_path/'code.o';lib=tmp_path/'code.so'
    source.write_text('.section .rodata.str1.1,"aMS",@progbits,1\n.Lmessage: .string "arbitrary payload"\n'
        '.text\n.globl subject\n.type subject,@function\nsubject: lea .Lmessage(%rip),%rax\nret\n'
        '.size subject,.-subject\n.section .note.GNU-stack,"",@progbits\n')
    subprocess.run([cc,'-c',str(source),'-o',str(obj)],check=True,capture_output=True)
    subprocess.run([cc,'-shared',str(obj),'-o',str(lib)],check=True,capture_output=True)
    facts=m._derive_declared_region(lib.read_bytes(),'subject')
    cert=object_origin(d.snapshot(obj),facts,d.snapshot(lib))['correspondence']
    assert cert['relocationChecks'][0]['targetIdentity']=='mergeable-string-unit-bytes'
    # Same named function / arbitrary relocated destination cannot pass.
    raw=bytearray(lib.read_bytes());needle=b'arbitrary payload';at=raw.index(needle);raw[at]^=1;lib.write_bytes(raw)
    facts=m._derive_declared_region(lib.read_bytes(),'subject')
    with pytest.raises(Unsupported,match='REFERENT_BYTES_MISMATCH'):
        object_origin(d.snapshot(obj),facts,d.snapshot(lib))


def test_unrelocated_opcode_and_wrong_call_target_are_rejected(binary):
    obj=binary.with_suffix('.o');original=binary.read_bytes()
    facts=m._derive_declared_region(original,'sample')
    raw=bytearray(original);section=m.function_region(original,'sample')[0]
    from riscv2x86_py.l1_link_correspondence import sections
    sec=sections(raw)[facts['functionSubject']['symbol']['sectionIndex']]
    at=sec[4]+facts['virtualAddress']-sec[3]
    raw[at]^=1;binary.write_bytes(raw)
    changed=m._derive_declared_region(bytes(raw),'sample')
    with pytest.raises(Unsupported,match='UNRELOCATED_BYTES_CHANGED'):
        object_origin(d.snapshot(obj),changed,d.snapshot(binary))
    raw=bytearray(original);call=next(r for r in facts['instructions'] if any(op['opcode']=='CALL' for op in r['structuredPcode']))
    displacement=at+call['address']-facts['virtualAddress']+1
    raw[displacement:displacement+4]=bytes(4);binary.write_bytes(raw)
    changed=m._derive_declared_region(bytes(raw),'sample')
    with pytest.raises(Unsupported,match='TARGET_IDENTITY_REQUIRED'):
        object_origin(d.snapshot(obj),changed,d.snapshot(binary))


def rv_images(tmp_path, *, relax=True, wrong_register=False):
    # Minimal sectioned objects, exact relocation records, no compiler witness.
    def image(code,kind,relocations):
        names=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.rela.text\0';strings=b'\0subject\0helper\0'
        payload=bytearray(64);text=len(payload);payload.extend(code)
        syms=len(payload);payload.extend(bytes(24))
        for name,value,size in ((1,0 if kind==1 else 4096,len(code)),(9,0 if kind==1 else 8192,0)):
            payload.extend(struct.pack('<IBBHQQ',name,0x12,0,1 if name==1 or kind!=1 else 0,value,size))
        st=len(payload);payload.extend(strings);ns=len(payload);payload.extend(names);rs=len(payload)
        for offset,typ in relocations:payload.extend(struct.pack('<QQq',offset,((0 if typ==51 else 2)<<32)|typ,0))
        shoff=len(payload)
        rows=[(0,0,0,0,0,0,0,0,0,0),(1,1,6,0 if kind==1 else 4096,text,len(code),0,0,2,0),
              (7,2,0,0,syms,72,3,1,8,24),(15,3,0,0,st,len(strings),0,0,1,0),
              (23,3,0,0,ns,len(names),0,0,1,0),(33,4,0,0,rs,24*len(relocations),2,1,8,24)]
        for row in rows:payload.extend(struct.pack('<IIQQQQIIQQ',*row))
        payload[:64]=struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+bytes(9),kind,243,1,0,0,shoff,5,64,0,0,64,6,4)
        return bytes(payload)
    # AUIPC ra; JALR ra; RET -> JAL ra,+4096; RET.
    original=bytes.fromhex('97000000e780000067800000')
    jal=(1<<12)|(1<<7)|0x6f
    if wrong_register:jal^=1<<7
    linked=jal.to_bytes(4,'little')+bytes.fromhex('67800000')
    obj=tmp_path/'rv.o';lib=tmp_path/'rv.so'
    obj.write_bytes(image(original,1,[(0,19)]+([(0,51)] if relax else [])))
    lib.write_bytes(image(linked,3,[]))
    return obj,lib


def test_rv_call_relaxation_has_checked_boundary_map(tmp_path):
    obj,lib=rv_images(tmp_path);facts=m._derive_declared_region(lib.read_bytes(),'subject')
    cert=object_origin(d.snapshot(obj),facts,d.snapshot(lib))['correspondence']
    assert cert['objectBytes']==12 and cert['linkedBytes']==8
    assert cert['instructionOffsetMap']==[[0,4096],[8,4100],[12,4104]]


@pytest.mark.parametrize('options',[{'relax':False},{'wrong_register':True}])
def test_unlicensed_relaxation_or_changed_link_register_cannot_pass(tmp_path,options):
    obj,lib=rv_images(tmp_path,**options);facts=m._derive_declared_region(lib.read_bytes(),'subject')
    with pytest.raises(Unsupported):object_origin(d.snapshot(obj),facts,d.snapshot(lib))


def test_actual_rv_linker_relaxes_calls_and_relocates_branches_and_strings(tmp_path):
    cc=shutil.which('riscv64-linux-gnu-gcc') or shutil.which('riscv64-linux-gnu-gcc-7')
    if not cc:pytest.skip('real RV64 GNU compiler/linker required')
    source=tmp_path/'rv-real.S';obj=tmp_path/'rv-real.o';lib=tmp_path/'rv-real.so'
    source.write_text('.section .rodata.str1.1,"aMS",@progbits,1\n.Ldata: .string "relocation fixture"\n'
        '.text\n.globl subject\n.type subject,@function\nsubject:\n'
        'addi sp,sp,-16\nsd ra,8(sp)\nbeq a0,zero,1f\ncall helper\n1: lla a0,.Ldata\n'
        'ld ra,8(sp)\naddi sp,sp,16\nret\n.size subject,.-subject\n'
        '.globl helper\n.hidden helper\n.type helper,@function\nhelper: ret\n.size helper,.-helper\n'
        '.section .note.GNU-stack,"",@progbits\n')
    subprocess.run([cc,'-march=rv64gc','-mabi=lp64d','-c',str(source),'-o',str(obj)],check=True,capture_output=True)
    subprocess.run([cc,'-shared',str(obj),'-o',str(lib)],check=True,capture_output=True)
    facts=m._derive_declared_region(lib.read_bytes(),'subject')
    cert=object_origin(d.snapshot(obj),facts,d.snapshot(lib))['correspondence']
    kinds={r['type'] for r in cert['relocationChecks']}
    assert kinds>={19,23,24} and kinds&{16,44}
    assert cert['objectBytes']>cert['linkedBytes']


def test_x86_pc_relative_field_before_an_immediate_uses_instruction_end(tmp_path):
    cc=shutil.which('gcc')
    if not cc:pytest.skip('native GCC required')
    source=tmp_path/'late.S';obj=tmp_path/'late.o';lib=tmp_path/'late.so'
    source.write_text('.section .rodata.str1.1,"aMS",@progbits,1\n.Ldata: .string "independent payload"\n'
        '.text\n.globl subject\n.type subject,@function\nsubject:\n'
        'imulq $0x1234,.Ldata(%rip),%rax\nret\n.size subject,.-subject\n'
        '.section .note.GNU-stack,"",@progbits\n')
    subprocess.run([cc,'-c',str(source),'-o',str(obj)],check=True,capture_output=True)
    subprocess.run([cc,'-shared',str(obj),'-o',str(lib)],check=True,capture_output=True)
    facts=m._derive_declared_region(lib.read_bytes(),'subject')
    cert=object_origin(d.snapshot(obj),facts,d.snapshot(lib))['correspondence']
    assert cert['relocationChecks'][0]['targetIdentity']=='mergeable-string-unit-bytes'
