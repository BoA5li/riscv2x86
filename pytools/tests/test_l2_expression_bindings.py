"""Replay producer-built v2 closures in the standard L2 static contract."""
import unittest
from types import SimpleNamespace as NS

from riscv2x86_py import l2_static_contract as static
from riscv2x86_py.compiler_expression import expression_from_ast
from riscv2x86_py.compiler_fragment_closure import _close_expression_candidate
from riscv2x86_py.compiler_value_flow import identity


def node(kind, typ="int", category="prvalue", **fields):
    return dict(kind=kind, type=dict(qualType=typ), valueCategory=category, **fields)


def expression_fixture(constraint, literal="1", unsigned=False):
    digest, fn, cid = map(identity, ("source", "function", "candidate"))
    memory = constraint.endswith("m")
    output = constraint.startswith(("=", "+"))
    typ = "unsigned short" if memory else "unsigned int" if unsigned else "int"
    tree = node("IntegerLiteral", value=literal)
    text = literal
    if memory:
        base = node("DeclRefExpr", "unsigned short *", "lvalue", referencedDecl=dict(id="obj"))
        tree = node("ArraySubscriptExpr", typ, "lvalue", inner=[base, tree])
        text = "obj[" + text + "]"
    elif unsigned:
        tree["type"]["qualType"] = typ
        text += "U"
    else:
        tree = node("UnaryOperator", opcode="-", inner=[tree])
        text = "-" + text
    expression = expression_from_ast(tree, source_digest=digest, function_identity=fn,
        declaration_identity=identity, source_range=lambda _: (1, 8))
    facts = dict(schemaVersion="riscv2x86.compiler-expression-slots.v1", sourceDigest=digest,
        functionIdentity=fn, candidateIdentity=cid, complete=True, slots=[
            dict(operandIndex=0, complete=True, expression=expression, reasonCode="", detail="")])
    facts["factsIdentity"] = identity(facts)
    key = dict(sourceDigest=digest, functionIdentity=fn, beginOffset=0, endOffset=10)
    original = dict(schemaVersion="source", candidateIdentity=cid, fragmentBindingKey=key,
        compilerExpressionFacts=facts, operandCarriers=[], valueNodes=[],
        downstreamUseEnumerationComplete=True)
    width = 16 if memory else 32
    ctype = dict(schemaVersion="riscv2x86.clang-operand-type.v1", canonicalType=typ,
        qualifiers="", pointeeQualifiers="", widthBits=width, alignmentBytes=width // 8,
        isInteger=True, isPointer=False, isSigned=not (memory or unsigned), pointeeType="",
        pointeeWidthBits=0, pointeeAlignmentBytes=0, pointeeIsInteger=False,
        sideEffectFree=True, expressionRepeatable=False, modifiableLvalue=memory)
    op = dict(exprText=text, constraint=constraint, compilerType=ctype)
    fragment = dict(id="frag", inputs=[] if output else [op], outputs=[op] if output else [],
                    clobbers=[], isVolatile=False)
    closed = _close_expression_candidate(original, fragment, source_digest=digest, function_identity=fn)
    authority = dict(fragmentId="frag", functionIdentity=fn, sourceDigest=digest, candidate=closed)
    authority["authorityIdentity"] = identity(authority)
    fragment.update(compilerFragmentAuthority=authority, compilerFragmentJoin=dict(fragmentId="frag",
        disposition="matched", candidateIdentity=cid, closureIdentity=closed["closureIdentity"]))
    access = closed["operandBindings"][0]["access"]
    approval = dict(sourceFragmentId="frag", sourceModelId="model", planId="plan",
        constraintsId="constraints", rendererContractId="renderer", sourceSliceDigest="slice",
        replacementDigest="replacement", shellSemanticsPreserved=True)
    body = dict(schemaVersion=static.SCHEMA, source=[dict(index=0, access=access, width=width,
        sign="signless", expression=text, early=False, tie=None)], target=[], structured=True,
        gnuOutputs=None, complete=True, sourceClobbers=[], volatile=False, memory=False, cc=False,
        authority=authority["authorityIdentity"], binding=static._binding(approval))
    approval[static.FIELD] = dict(body, contractIdentity=identity(body))
    shell = NS(operand_modes=["0:" + access], tied_operands=[], early_clobbers=[], constraints=[])
    return fragment, approval, digest, shell


class ExpressionTests(unittest.TestCase):
    def test_roles(self):
        for constraint in ("i", "n", "m", "=m", "+m"):
            with self.subTest(constraint=constraint):
                args = expression_fixture(constraint)
                self.assertEqual(static.replay(*args), args[1][static.FIELD]["contractIdentity"])
        self.assertTrue(static.replay(*expression_fixture("i", "0", True)))

    def test_rehashed_carrier_tampering(self):
        for constraint, field, value in (("i", "constantValue", 1), ("m", "valueNodeIdentity", "other"),
                ("=m", "evaluationBindingIdentity", "stale"), ("i", "expressionIdentity", "other"),
                ("m", "operandIndex", 1)):
            with self.subTest(field=field):
                args = expression_fixture(constraint)
                fragment, approval = args[:2]
                authority = fragment["compilerFragmentAuthority"]
                candidate = authority["candidate"]
                candidate["operandCarriers"][0][field] = value
                candidate.pop("closureIdentity")
                candidate["closureIdentity"] = identity(candidate)
                fragment["compilerFragmentJoin"]["closureIdentity"] = candidate["closureIdentity"]
                authority.pop("authorityIdentity")
                authority["authorityIdentity"] = identity(authority)
                body = approval[static.FIELD]
                body["authority"] = authority["authorityIdentity"]
                body.pop("contractIdentity")
                body["contractIdentity"] = identity(body)
                with self.assertRaisesRegex(ValueError, "compiler-closure-invalid"):
                    static.replay(*args)

    def test_changed_live_operand(self):
        for field, value in (("exprText", "obj[0]"), ("constraint", "r"), ("compilerType", {})):
            args = expression_fixture("m")
            args[0]["inputs"][0][field] = value
            with self.assertRaisesRegex(ValueError, "expression-source-binding"):
                static.replay(*args)

    def test_unproved_conversions(self):
        for text in ("(unsigned char)-1", "1", "other++", ""):
            args = expression_fixture("i")
            body = args[1][static.FIELD]
            body["source"][0]["expression"] = text
            body.pop("contractIdentity")
            body["contractIdentity"] = identity(body)
            with self.assertRaisesRegex(ValueError, "expression-text-mismatch"):
                static.replay(*args)

    def test_foreign_function_and_side_effects(self):
        from copy import deepcopy
        for change in ("function", "sideEffectFree", "modifiableLvalue"):
            with self.subTest(change=change):
                args = expression_fixture("=m")
                authority = args[0]["compilerFragmentAuthority"]
                if change == "function":
                    authority["functionIdentity"] = identity("foreign")
                    authority.pop("authorityIdentity")
                    authority["authorityIdentity"] = identity(authority)
                    body = args[1][static.FIELD]
                    body["authority"] = authority["authorityIdentity"]
                    body.pop("contractIdentity")
                    body["contractIdentity"] = identity(body)
                    with self.assertRaisesRegex(ValueError, "expression-scope"):
                        static.replay(*args)
                else:
                    inputs = deepcopy(authority["candidate"]["expressionClosureInputs"])
                    inputs["fragment"]["outputs"][0]["compilerType"][change] = False
                    with self.assertRaises(ValueError):
                        _close_expression_candidate(inputs["candidate"], inputs["fragment"],
                            source_digest=args[2], function_identity=authority["functionIdentity"])

    def test_no_declaration_without_rebuilt_evidence(self):
        fragment, approval, _, _ = expression_fixture("i")
        bindings = fragment["compilerFragmentAuthority"]["candidate"]["operandBindings"]
        with self.assertRaisesRegex(ValueError, "declaration-binding-missing"):
            static.check_operands(fragment, approval[static.FIELD], bindings)
