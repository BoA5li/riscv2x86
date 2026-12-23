import unittest
from riscv2x86_py.gnu_operand_relations import derive,validate,identity

class RestrictedTests(unittest.TestCase):
    def test_access(self):
        for outputs,inputs,mode in [([],['cr'],'input'),(['=cr'],[],'output'),(['+cr'],['cr'],'read_write')]:
            r=derive(outputs,inputs,retain_register_class=True)
            self.assertEqual(r['operands'][0]['access'],mode)
            self.assertTrue(r['registerMappingProofRequired'])
            self.assertFalse(r['semanticApproval'])
            self.assertFalse(r['productionAcceptanceComplete'])
            validate(r,retain_register_class=True)
            with self.assertRaises(ValueError):
                validate(r)
    def test_tie_and_tampering(self):
        r=derive(['=&cr'],['0'],retain_register_class=True)
        self.assertTrue(r['operands'][0]['earlyClobber'])
        self.assertEqual(r['operands'][1]['allowedRegisters'],list(range(8,16)))
        r['operands'][1]['allowedRegisters'].append(16)
        del r['relationIdentity']
        r['relationIdentity']=identity(r)
        with self.assertRaises(ValueError):
            validate(r,retain_register_class=True)
    def test_guard(self):
        with self.assertRaisesRegex(ValueError,'PROOF_REQUIRED'):
            derive(['+cr'],['cr'])
        for invalid in ['c','rc','crr','cr,r','&cr','=cr']:
            with self.assertRaises(ValueError):
                derive([],[invalid],retain_register_class=True)
        with self.assertRaises(ValueError):
            derive([],['%cr','r'],retain_register_class=True)
    def test_unchanged(self):
        self.assertEqual(derive(['+r'],['r']),derive(['+r'],['r'],retain_register_class=True))
