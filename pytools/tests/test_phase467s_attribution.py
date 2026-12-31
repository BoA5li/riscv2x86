from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'experiment'))
import phase467s_attribution as s
sys.path.pop(0)


class Attribution(unittest.TestCase):
    def test_constraints(self):
        for c in ('cr','+cr','=cr'):
            self.assertEqual(s.classify(1, "error: invalid input constraint '"+c+"'",False),'cr_rejected')
            self.assertTrue(s.CR.search('"'+c+'"(v)'))
        self.assertFalse(s.CR.search('"r"(cr)'))

    def test_other(self):
        self.assertEqual(s.classify(1,'error: unsupported target',False),'other_error')
        self.assertEqual(s.classify(-9,'',False),'signal')
        self.assertEqual(s.classify(0,'',False),'invalid_output')

    def test_environment(self):
        with patch.dict(os.environ,RISCV2X86_RVC_COMPAT='before'):
            with self.assertRaises(ValueError),s.compat(True):
                self.assertEqual(os.environ['RISCV2X86_RVC_COMPAT'],'1')
                raise ValueError()
            self.assertEqual(os.environ['RISCV2X86_RVC_COMPAT'],'before')

    def test_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'test.o'
            for machine,valid in ((243,True),(62,False)):
                path.write_bytes(bytes([127,69,76,70,2,1]+[0]*10+[1,0,machine,0]))
                self.assertEqual(s.rv64(path),valid)

    def test_archived_flags(self):
        failure=dict(diagnostics=dict(command=['/front','/source','--','foreign']))
        with self.assertRaisesRegex(ValueError,'inspection flags'):
            s.compare(Path('/source'),Path('/front'),failure,[],'clang',[1])

    def test_isolated_matrix(self):
        src=Path('/source')
        flags=['--target=riscv64-linux-gnu','--sysroot=/sysroot',*s.COMMON]
        failure=dict(diagnostics=dict(command=['/front',str(src),'--',*flags]),
                     failureStage='frontend_execution')
        with patch.object(s.shutil,'which',return_value='gcc'),patch.object(s,'invoke') as run,patch.object(s,'inspect') as front:
            s.compare(src,Path('/front'),failure,[],'clang',[1])
            self.assertEqual(run.call_count,3)
            for call in run.call_args_list:
                self.assertIn(src,call.args[0])
                self.assertIn('-c',call.args[0])
            self.assertEqual([c.args[4] for c in front.call_args_list],[0,1])
