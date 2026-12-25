import subprocess
import pytest
from riscv2x86_py.lrsc_sequence import candidate, SequenceError
from riscv2x86_py.schema import AsmFragment, AsmOperand
from riscv2x86_py.assemble import assemble
from riscv2x86_py.lift import lift
from riscv2x86_py.pcode_ir import from_lifted
from riscv2x86_py.translate import translate
from tests.e2e.unicorn_runner import run_rv64
from tests.test_lrsc_target import case as bound_case
from riscv2x86_py.assemble import _PLACEHOLDER_REGS_INT as PHR

CASES = [
    ("fetch_add_w",
     "1: lr.w.aq  %[old_v], (%[addr])\n"
     "   add      %[scratch], %[old_v], %[v]\n"
     "   sc.w.rl  %[status], %[scratch], (%[addr])\n"
     "   bnez     %[status], 1b\n",
     16, 5, 16, 21, 4),

    ("fetch_or_d",
     "1: lr.d.aq  %[old_v], (%[addr])\n"
     "   or       %[scratch], %[old_v], %[v]\n"
     "   sc.d.rl  %[status], %[scratch], (%[addr])\n"
     "   bnez     %[status], 1b\n",
     240, 271, 240, 511, 8),

    ("fetch_sub_w",
     "1: lr.w.aq  %[old_v], (%[addr])\n"
     "   sub      %[scratch], %[old_v], %[v]\n"
     "   sc.w.rl  %[status], %[scratch], (%[addr])\n"
     "   bnez     %[status], 1b\n",
     32, 8, 32, 24, 4),

    ("fetch_addi_imm",
     "1: lr.w.aq  %[old_v], (%[addr])\n"
     "   addi     %[scratch], %[old_v], 1\n"
     "   sc.w.rl  %[status], %[scratch], (%[addr])\n"
     "   bnez     %[status], 1b\n",
     0, 0, 0, 1, 4),
]

@pytest.mark.parametrize("case", CASES, ids=[c[0] for c in CASES])
def test_lrsc_rmw_unicorn(case):
    name, asm, init, val, exp_old, exp_new, width = case

    frag = AsmFragment(
        rawAsmText=asm,
        outputs=[
            AsmOperand(constraint="=&r", exprText="old_v", symbolicName="old_v", isOutput=True),
            AsmOperand(constraint="=&r", exprText="scratch", symbolicName="scratch", isOutput=True),
            AsmOperand(constraint="=&r", exprText="status", symbolicName="status", isOutput=True),
        ],
        inputs=[
            AsmOperand(constraint="r", exprText="addr", symbolicName="addr"),
            AsmOperand(constraint="r", exprText="v", symbolicName="v"),
        ],
        clobbers=["memory"],
    )
    a = assemble(frag); assert a.ok, a.error
    l = lift(a.machine_code); assert l.ok
    blocks, s = from_lifted(l.insns)
    # This source-only fixture lacks a compiler-bound read/write object.
    # Check the semantic gate, not a refusal due to missing API arguments.
    tr = translate(frag, l, s, machine_code=a.machine_code, xlen=64,
                   blocks=blocks, runtime_facts=a.translation_runtime_facts)
    assert tr.kind == 'unsupported', tr
    assert 'phase6e.no_approved_plan' in tr.reasonCodes, tr.notes
    observed = _execute(a.machine_code, _frag_to_reg_inputs(frag, [DATA, val]),
                        _output_reg_names(frag), init, width)
    assert observed == (exp_old, exp_new, 0, exp_new)
    if name == 'fetch_addi_imm':
        # The registered sequence requires a register ALU input.
        with pytest.raises(SequenceError, match='LRSC_ALU_UNSUPPORTED'):
            candidate(a.machine_code)
    else:
        sequence = candidate(a.machine_code)
        assert sequence['operation'] == name.rsplit('_',1)[0]
        assert sequence['memoryWidthBits'] == width*8


DATA = 0x30000


def _execute(machine, inputs, outputs, init, width):
    raw = init.to_bytes(width, 'little') + bytes([0xa5]) * (8-width)
    rv = run_rv64(machine, reg_inputs=inputs, reg_outputs=outputs,
                  mem_inputs={DATA:raw}, mem_outputs={DATA:8})
    assert rv.error is None, rv.error
    assert rv.mem_out[DATA][width:] == raw[width:]
    return (*(rv.regs_out[reg] for reg in outputs),
            int.from_bytes(rv.mem_out[DATA][:width], 'little'))


@pytest.mark.parametrize('case', CASES[:3], ids=[c[0] for c in CASES[:3]])
def test_bound_lrsc_rmw_unicorn(case, tmp_path):
    # Execute exactly the bytes bound to the compiler fixture and passed to translate.
    name, _, init, val, exp_old, exp_new, width = case
    bits = width * 8
    frag, facts, machine, _, env, _, _ = bound_case(bits, name.rsplit('_',1)[0])
    lifted = lift(machine)
    assert lifted.ok, lifted.error
    blocks, summary = from_lifted(lifted.insns)
    result = translate(frag, lifted, summary, machine_code=machine, xlen=64,
                       blocks=blocks, runtime_facts=facts, target_environment=env)
    assert result.kind == 'x86_inline_asm', result.notes
    approval = result.metadata['approvalArtifact']
    assert approval['proofStatus'] == 'approved'
    assert approval['l2LrscProofFacts']['complete'] is True
    seq = candidate(machine)
    regs = ['x'+str(seq[k+'Register']) for k in ('old','next','status')]
    inputs = {'x'+str(seq['addressRegister']):DATA, 'x'+str(seq['inputRegister']):val}
    expected = _execute(machine, inputs, regs, init, width)
    assert expected == (exp_old, exp_new, 0, exp_new)
    source = tmp_path/'probe.c'
    target = tmp_path/'probe'
    source.write_text('#include <stdint.h>\n#include <stdio.h>\n'
        f'static void probe(uint{bits}_t *p, unsigned long value) {{'
        'unsigned long old, next, status;\n' + result.replacement +
        '\nprintf("%lu %lu %lu %lu\\n",old,next,status,(unsigned long)*p); }\n'
        f'int main(void){{ uint{bits}_t data[2]={{ {init}, 123 }};'
        f'probe(data,{val}); return data[1]!=123; }}\n')
    subprocess.run(['gcc','-std=gnu11','-O2','-Wall','-Wextra','-Werror',
                    str(source),'-o',str(target)],check=True,timeout=30)
    actual = subprocess.check_output([str(target)],text=True,timeout=10)
    assert tuple(map(int,actual.split())) == expected


def _frag_to_reg_inputs(frag, vals):
    n_out = len(frag.outputs)
    regs = {}
    for i in range(n_out):
        regs[PHR[i]] = 0
    for j, v in enumerate(vals):
        regs[PHR[n_out + j]] = v & ((1 << 64) - 1)
    return regs

def _output_reg_names(frag):
    return [PHR[i] for i in range(len(frag.outputs))]
