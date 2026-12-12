"""Target contract for total RISC-V integer quotient and remainder."""

from functools import lru_cache

CONTRACT = "x86.gnu-att.gpr.total-integer-division.u32-u64.v1"
KINDS = frozenset(
    f"{prefix}{sign}_{result}"
    for prefix in ("", "word_")
    for sign in ("signed", "unsigned")
    for result in ("quotient", "remainder")
)


def parameters(kind):
    return (
        32 if kind.startswith("word_") else 64,
        kind.startswith(("signed_", "word_signed_")),
        kind.endswith("_remainder"),
    )


def clobbers(kind):
    _, signed, _ = parameters(kind)
    return ("rax", "rdx", "rcx") if signed else ("rax", "rdx")


@lru_cache(maxsize=len(KINDS))
def lemma(kind):
    """Check result selection and exclusion of x86's exceptional cases."""
    try:
        import z3
    except ImportError:
        return False

    width, signed, remainder = parameters(kind)
    a, b = z3.BitVecs("divide_numerator divide_denominator", width)
    minimum = 1 << (width - 1)
    overflow = z3.And(a == minimum, b == -1) if signed else z3.BoolVal(False)
    if remainder:
        ordinary = z3.SRem(a, b) if signed else z3.URem(a, b)
        source = z3.If(b == 0, a, z3.If(overflow, 0, ordinary))
    else:
        ordinary = a / b if signed else z3.UDiv(a, b)
        source = z3.If(b == 0, -1, z3.If(overflow, a, ordinary))

    zero_result = a if remainder else z3.BitVecVal(-1, width)
    overflow_result = z3.BitVecVal(0, width) if remainder else a
    # Model the tested edge and the two operands of the overflow guard
    # independently from the source's total operator.
    reaches_divider = z3.And(b != 0, z3.Not(overflow))
    target = z3.If(reaches_divider, ordinary, z3.If(b == 0, zero_result, overflow_result))
    if width == 32:
        source, target = z3.SignExt(32, source), z3.SignExt(32, target)
    solver = z3.Solver()
    solver.set(timeout=2000)
    solver.add(z3.Or(source != target, z3.And(reaches_divider, z3.Or(b == 0, overflow))))
    return solver.check() == z3.unsat


def asm(kind, lhs_slot=1, rhs_slot=2):
    width, signed, remainder = parameters(kind)
    suffix, lhs, rhs, low, high, scratch = (
        ("q", f"%{lhs_slot}", f"%{rhs_slot}", "%%rax", "%%rdx", "%%rcx") if width == 64
        else ("l", f"%k{lhs_slot}", f"%k{rhs_slot}", "%%eax", "%%edx", "%%ecx")
    )
    lines = [f"mov{suffix} {lhs}, {low}", f"test{suffix} {rhs}, {rhs}", "jnz 1f"]
    if not remainder:
        lines.append(f"mov{suffix} $-1, {low}")
    lines += ["jmp 3f", "1:"]
    if signed:
        move = "movabsq" if width == 64 else "movl"
        lines += [
            f"cmp{suffix} $-1, {rhs}", "jne 2f",
            f"{move} ${1 << (width - 1)}, {scratch}",
            f"cmp{suffix} {scratch}, {low}", "jne 2f",
        ]
        if remainder:
            lines.append(f"xor{suffix} {low}, {low}")
        lines += ["jmp 3f", "2:", "cqto" if width == 64 else "cltd"]
    else:
        lines.append("xorl %%edx, %%edx")
    lines.append(f"{'idiv' if signed else 'div'}{suffix} {rhs}")
    if remainder:
        lines.append(f"mov{suffix} {high}, {low}")
    lines += ["3:", f"movq {low}, %0" if width == 64 else "movslq %%eax, %0"]
    return "\n".join(lines)
