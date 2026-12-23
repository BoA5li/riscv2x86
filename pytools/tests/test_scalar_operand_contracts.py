import json
import platform
import shutil
import subprocess
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest
from riscv2x86_py import source_model as sm, wide_integer_target as target
from riscv2x86_py.pcode_ir import Var, VarKind


def model(opcode, count=5, reverse=False):
    access = sm.SourceOperandAccess
    mul = opcode == "INT_MULT"
    n = 3 if mul else 1 if opcode == "INT_LEFT" else 2
    expr = NS(c_type_id="unsigned long", is_side_effect_free=True, is_repeatable=True, is_modifiable=True)
    slots = tuple(NS(source_operand_index=i, reads=i != 0 or not mul, writes=i == 0,
                     access=access.INPUT if i else access.OUTPUT if mul else access.READ_WRITE,
                     kind=sm.SourceOperandKind.REGISTER, compiler_immediate_value=None,
                     width_bits=64, signedness=sm.SourceSignedness.UNSIGNED, fixed_register_name=None,
                     early_clobber=False, tied_to_source_operand_index=None, read_before_write=not mul,
                     expression=expr, lvalue=expr, compiler_integer_type_complete=True,
                     compiler_expression_evaluation_complete=True) for i in range(n))
    regs = [Var(VarKind.REG, "register", i * 8, 8, f"a{i}") for i in range(n)]
    tmp = Var(VarKind.UNIQUE, "unique", 16, 8 if n == 1 else 1)

    def op(code, out, *args):
        return NS(opcode=code, output=out, inputs=args)

    if mul:
        ops = [op(opcode, *regs)]
    elif n == 1:
        ops = [op("COPY", tmp, Var(VarKind.CONST, "const", count, 8)),
               op(opcode, regs[0], regs[0], tmp)]
    else:
        ops = [op(opcode, tmp, *regs), op("INT_ZEXT", regs[0], tmp)]
    operands = NS(operands=slots, complete=True)
    operation = NS(kind=sm.SourceOperationKind.REGISTER_ONLY, may_trap=False, complete=True,
                   has_control_flow=False, has_call=False, has_return=False, reads_memory=False, writes_memory=False)
    runtime = NS(structurally_valid=True, rv_to_operand_index={r.name: i for i, r in enumerate(regs)})
    value = sm._build_value_operation_model(blocks=[NS(ops=ops[::-1] if reverse else ops)],
        operation=operation, runtime_status=runtime, operands=operands)
    return NS(value_operation=value, xlen=64, operation=operation, operands=operands,
              memory=operation, atomic=NS(present=False), barrier=NS(present=False),
              registers=NS(reads_or_writes_stack_pointer=False, reads_or_writes_frame_pointer=False),
              implicit_state=NS(complete=True, reads_stack_pointer=False, writes_stack_pointer=False,
                  reads_frame_pointer=False, writes_frame_pointer=False, reads_implicit_machine_state=False,
                  writes_implicit_machine_state=False, reads_special_register_names=(), writes_special_register_names=()),
              shell=NS(all_operands=[NS(compiler_type=NS(side_effect_free=True)) for _ in slots],
                       has_asm_goto=False, has_memory_clobber=False, clobbers=(), has_cc_clobber=False, is_volatile=True),
              operand_relation_error=None, operand_relation_identity="test", operand_permutations=(tuple(range(n)),))


def render(m):
    assert m.value_operation and target.contract_for(m.value_operation) == target.SCALAR
    assert not target.applicability_failures(m)
    from riscv2x86_py.candidate_plans import _generate_register_only_candidates
    plan, = _generate_register_only_candidates(NS(is_shell_neutral=False, target_is_x86=True), m)
    from riscv2x86_py.production_target_environment import production_target_environment
    env = production_target_environment()
    derived = target.derive(m, plan, env)
    assert derived.success and derived.constraints.preserve_cc_clobber
    return NS(plan=plan, constraints=derived.constraints)


@pytest.mark.parametrize("code", ["INT_MULT", "INT_LEFT", "INT_SLESS"])
def test_binding(code):
    m = model(code)
    approved = render(m)
    recipe = target.recipe(approved)[1]
    assert recipe.output_operand_indexes == (0,)
    assert recipe.input_operand_indexes == tuple(range(1, len(m.operands.operands)))
    assert approved.constraints.operand_constraints[0].early_clobber == (code == "INT_MULT")
    from riscv2x86_py.phase6d_common import _validate_operand_bindings
    assert _validate_operand_bindings(NS(source_model=m, candidate_plan=approved.plan,
                                         constraints=approved.constraints)) is None
    approved.plan = NS(metadata={**approved.plan.metadata, "semantic_input_indexes": ()})
    assert target.recipe(approved) is None
    m.operands.operands[0].width_bits = 32
    assert target.applicability_failures(m)


def test_rejections():
    assert model("INT_SLESS", reverse=True).value_operation is None
    assert model("INT_LEFT", 64).value_operation is None
    m = model("INT_MULT")
    m.operands.operands[1].tied_to_source_operand_index = 0
    assert target.applicability_failures(m)
    for code in ("INT_LEFT", "INT_SLESS"):
        m = model(code)
        assert target.contract_for(replace(m.value_operation, result_operand_index=3)) is None
        m.operands.operands[0].read_before_write = False
        assert target.applicability_failures(m)


@pytest.mark.parametrize("width", [32, 64])
def test_lemmas(width):
    pytest.importorskip("z3")
    for kind in (*target.RW_COMPARE, "unsigned_mul"):
        assert target.scalar_lemma(kind, width)
    for kind in target.RW_SHIFTS:
        for count in (0, 1, width - 1):
            assert target.scalar_lemma(kind, width, count)
        assert not target.scalar_lemma(kind, width, width)


@pytest.mark.skipif(not shutil.which("gcc") or platform.machine() != "x86_64", reason="requires x86-64 GCC")
def test_native(tmp_path):
    def template(code):
        return json.dumps(target.recipe(render(model(code)))[1].template)
    source = tmp_path / "scalar.c"
    source.write_text(f"""
    typedef unsigned long U;
    int main(void) {{
        U values[] = {{0,1,~0UL,1UL<<63,(1UL<<63)-1,12345678}};
        for(int i=0;i<6;i++) for(int j=0;j<6;j++) {{
            U a=values[i], b=values[j], p, s=a, t=a;
            asm volatile({template('INT_MULT')} : "=&r"(p) : "r"(a),"r"(b) : "cc");
            asm volatile({template('INT_SLESS')} : "+r"(s) : "r"(b) : "cc");
            asm volatile({template('INT_LEFT')} : "+r"(t) : : "cc");
            if (p!=a*b || s!=((long)a<(long)b) || t!=(a<<5)) return 1;
        }}
        return 0;
    }}""")
    for level in ("-O0", "-O2", "-O3"):
        exe = tmp_path / "scalar"
        subprocess.run(["gcc", level, source, "-o", exe], check=True)
        subprocess.run([exe], check=True)
