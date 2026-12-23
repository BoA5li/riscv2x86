"""Relocate a single local GNU register variable into an allocator-owned GPR."""
import hashlib
from pathlib import Path
import re


def require(ok):
    if not ok:
        raise ValueError("l2.interface.local-register-binding")


def mapping(fragment, contract, approval, data=None):
    try:
        return _mapping(fragment, contract, approval, data)
    except (KeyError, AttributeError, IndexError, TypeError, OSError, RuntimeError) as exc:
        raise ValueError("l2.interface.local-register-binding") from exc


def _mapping(fragment, contract, approval, data):
    from .wide_integer_target import CONTRACT, SIGNED_CONTRACT, division_target
    ops = fragment["outputs"] + fragment["inputs"]
    fixed = [(i, op) for i, op in enumerate(ops) if op.get("compilerFixedRegister")]
    if not fixed:
        return None
    require(len(fixed) == 1 and len(fragment["outputs"]) == 1
            and approval.get("rendererSemanticContractId") in
            (CONTRACT, SIGNED_CONTRACT, division_target.CONTRACT)
            and approval.get("proofStatus") == "approved"
            and approval.get("shellSemanticsPreserved") is True
            and approval.get("architectureSemanticsPreserved") is True)
    index, op = fixed[0]
    decl = op["compilerFixedRegisterDeclaration"]
    reg = op["compilerFixedRegister"]
    path = Path(fragment["fileName"]).resolve()
    auth = fragment["compilerFragmentAuthority"]
    candidate = auth["candidate"]
    require(decl["scope"] == "local" and decl["asmUseInventoryComplete"] is True
            and all(type(decl[k]) is int and decl[k] == n for k, n in
                    (("functionAsmCount", 1), ("currentAsmReferences", 1), ("otherAsmReferences", 0)))
            and Path(decl["spellingFile"]).resolve() == path
            and re.fullmatch(r"a[0-7]|x1[0-7]", reg)
            and candidate["complete"] is True and auth["targetTriple"].startswith("riscv64")
            and contract["authority"] == auth["authorityIdentity"])
    binding, target = candidate["operandBindings"][index], contract["target"][index]
    require(binding["operandIndex"] == target["index"] == index and binding["complete"] is True
            and binding["declarationIdentity"] and binding["access"] == target["access"]
            and target["classes"] == ["general_register"] and target["gnu"] == "r"
            and op["constraint"] in ("r", "=r", "+r")
            and all(re.fullmatch(r"[A-Za-z_]\w*", o["exprText"], re.ASCII) for o in ops))
    if data is None:
        data = path.read_bytes()
    require("sha256:" + hashlib.sha256(data).hexdigest() == auth["sourceDigest"])
    start, stop = decl["declarationBegin"], decl["declarationEnd"]
    left, right = decl["labelBegin"], decl["labelEnd"]
    begin, end = fragment["beginOffset"], fragment["endOffset"]
    require(all(type(x) is int for x in (start, stop, left, right, begin, end))
            and 0 <= start < stop < begin < end <= len(data) and start < left < right < begin
            and data[start:stop] == decl["declarationText"].encode()
            and data[left:right] == ('"' + reg + '"').encode())
    # Clang's VarDecl may end before the asm label for an uninitialized output.
    # Only delete the attribute. Keep storage class, initializer and byte offsets.
    match = re.fullmatch(
        rb'register\s+(?:\w+\s+)+' + re.escape(op["exprText"].encode()) +
        rb'\s*(?P<attr>(?:__asm__|__asm|asm)\s*\(\s*(?P<label>"\w+")\s*\))'
        rb'\s*(?P<init>=\s*[A-Za-z_]\w*)?\s*;\s*', data[start:begin])
    require(match and start + match.start("label") == left and start + match.end("label") == right
            and (op["constraint"] == "=r" or match["init"])
            and re.match(rb'\s*return\s+' + re.escape(ops[0]["exprText"].encode()) +
                         rb'\s*;\s*}', data[end:]))
    return dict(operandIndex=index, sourceRegister=reg, targetClass="general_register",
                declarationIdentity=binding["declarationIdentity"], sourceDigest=auth["sourceDigest"],
                begin=start + match.start("attr"), end=start + match.end("attr"))


def checked(fragment, approval, data=None):
    from .l2_static_contract import FIELD, _validate_contract
    contract, _ = _validate_contract(approval.get(FIELD), approval)
    edit = mapping(fragment, contract, approval, data)
    require(edit and contract.get("localRegister") == edit
            and approval["sourceFragmentId"] == fragment["id"])
    from .l2_static_contract import _compiler_bindings
    _compiler_bindings(fragment, edit["sourceDigest"])
    return edit


def prefix(fragment, approval, data, previous, begin):
    """Replay the companion edit inside the gap before this asm only."""
    if not any(o.get("compilerFixedRegister") for o in fragment.get("outputs", []) + fragment.get("inputs", [])):
        return data[previous:begin]
    edit = checked(fragment, approval, data)
    lo, hi = edit["begin"], edit["end"]
    require(previous <= lo < hi <= begin == fragment["beginOffset"])
    return data[previous:lo] + b" " * (hi-lo) + data[hi:begin]
