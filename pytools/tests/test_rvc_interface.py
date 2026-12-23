import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from riscv2x86_py import rvc_interface as rv
from riscv2x86_py import l2_static_contract as static


SOURCE = b'__asm__ ("c.xor %0,%1" : "+cr"(r) : "cr"(b));'
TARGET = '__asm__ ("xorq %1, %0" : "+r"(r) : "r"(b) : "cc");'


class InterfaceTests(TestCase):
    def setUp(self):
        view, sites = rv.project(SOURCE)
        self.site = sites[0]
        self.ev = dict(site=self.site, expansions=['c.xor a0,a1'], flags=list(rv.FLAGS),
                       sourceDigest=rv.digest(SOURCE), viewDigest=rv.digest(view),
                       compiler=rv.digest(b'gcc'), objectDigest=rv.digest(b'object'))
        typed = dict(schemaVersion='riscv2x86.clang-operand-type.v1',
                     canonicalType='unsigned long', qualifiers='', pointeeQualifiers='',
                     widthBits=64, alignmentBytes=8, isInteger=True, isPointer=False,
                     isSigned=False, pointeeType='', pointeeWidthBits=0, pointeeAlignmentBytes=0,
                     pointeeIsInteger=False, sideEffectFree=True, expressionRepeatable=True,
                     modifiableLvalue=True)
        self.frag = dict(id='frag', rawAsmText=self.site['asm'], astBeginOffset=0,
                         endOffset=len(SOURCE), line=1, clobbers=[], gotoLabels=[],
                         outputs=[dict(constraint='+cr', exprText='r', compilerType=typed)],
                         inputs=[dict(constraint='cr', exprText='b', compilerType=typed)],
                         compilerFragmentAuthority=dict(fragmentId='frag', authorityIdentity='a', targetTriple='riscv64-linux-gnu',
                             sourceDigest=rv.digest(SOURCE), rvcInspection=self.ev))
        src = [dict(index=i, access=a, early=False, tie=None, width=64, sign='unsigned',
                    expression='rb'[i]) for i, a in enumerate(('read_write', 'input'))]
        self.body = dict(complete=True, authority='a', source=src, gnuOutputs=[0], gnuInputs=[1],
                         target=[dict(x, classes=['general_register'], gnu='') for x in src],
                         rvcTemplate='xorq %1, %0', preserveCc=True, preserveMemory=False,
                         preserveVolatile=False, labels=[])
        self.approval = dict(sourceFragmentId='frag', proofStatus='approved',
                             planId='plan', constraintsId='constraints',
                             architectureSemanticsPreserved=True, shellSemanticsPreserved=True,
                             replacementKind='gnu_inline_asm')

    def proof(self, replacement=TARGET):
        return rv.mapping(self.frag, self.body, self.approval, replacement)

    def test_scope_and_offsets(self):
        prefix = b'/* ' + SOURCE + b' */ const char *s="cr";\n'
        view, sites = rv.project(prefix + SOURCE)
        self.assertEqual(list(sites), [len(prefix)])
        self.assertEqual(view, prefix + SOURCE.replace(b'cr"', b'r" '))
        with TemporaryDirectory() as d, patch.dict(os.environ, RISCV2X86_RVC_COMPAT='0'):
            path = Path(d)/'source.c'
            path.write_bytes(SOURCE)
            with rv.analysis_view(path) as state:
                self.assertEqual(state, ((), None))
            self.assertEqual(path.read_bytes(), SOURCE)

    def test_unsupported_shape(self):
        for template in (b'c.xor %0,x12', b'c.xor %1,%0', b'c.xor %0,%1; nop'):
            with self.assertRaises(ValueError):
                rv.project(SOURCE.replace(b'c.xor %0,%1', template))

    def test_register_class(self):
        for rows in ([], ['c.xor a0,a6'], ['c.xor t0,s0'], ['c.xor a0,a1', 'c.xor x16,x9']):
            self.ev['expansions'] = rows
            with self.assertRaises(ValueError):
                self.proof()
        self.ev['expansions'] = ['c.xor x8,x15', 'c.xor s0,a5']
        self.assertEqual(self.proof()['operandOrder'], [0, 1])

    def test_rendered_constraint_and_binding(self):
        for changed in ('=r', '+a', '+cr'):
            with self.assertRaises(ValueError):
                self.proof(TARGET.replace('+r', changed))
        self.body['target'][0]['classes'] = ['memory']
        with self.assertRaises(ValueError):
            self.proof()

    def test_slice(self):
        rv.check_slice(self.frag, SOURCE.decode())
        with self.assertRaises(ValueError):
            rv.check_slice(self.frag, SOURCE.decode().replace('cr', 'r'))

    def test_stale_site(self):
        self.ev['site']['start'] = 1
        with self.assertRaises(ValueError):
            self.proof()

    def test_l2_replay(self):
        bindings = [dict(complete=True, operandIndex=i, access=row['access'],
                         signedness='unsigned', widthBits=64, valueNodeIdentity=str(i))
                    for i, row in enumerate(self.body['source'])]
        self.body['rvcMapping'] = self.proof()
        def replay():
            with patch.object(static, '_compiler_bindings', return_value=bindings):
                static.check_operands(self.frag, self.body, approval=self.approval,
                                      replacement=TARGET, digest=rv.digest(SOURCE))
        replay()
        self.body['rvcMapping']['relation']['operands'][0]['allowedRegisters'].append(16)
        with self.assertRaises(ValueError):
            replay()
        del self.body['rvcMapping']
        with self.assertRaises(ValueError):
            replay()
