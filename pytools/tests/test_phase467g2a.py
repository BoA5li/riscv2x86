"""Check compiler-lane and executable-branch evidence independently."""
import unittest

from riscv2x86_py.l3_control_deployment import check_binary_goto, check_parameters
from riscv2x86_py.l3_control_machine import graph


def region(*lanes):
    return dict(inputParameters=list(lanes), inertPointers=[2])


def branch(code):
    # cmpq followed by short Jcc, using the first two SysV argument registers.
    area = dict(start=0, end=5, exits=[5, 7], exitRoles={'taken': 7, 'fallthrough': 5})
    return graph(bytes.fromhex(code), 0, area, 62)


def predicate(kind, left=0, right=1):
    return dict(kind=kind, left=f'parameter:{left}', right=f'parameter:{right}')


class ControlBindingTests(unittest.TestCase):
    def test_compiler_lanes(self):
        check_parameters(region(0, 1), region(1, 0))
        check_parameters(region(0), region(0))
        for invalid in (region(1), region(0, 0), region(1, 3), region(0, 2),
                        region(False, 1), dict(inputParameters=[1, 0], inertPointers=[])):
            with self.assertRaises(ValueError):
                check_parameters(region(0, 1), invalid)

    def test_converse_comparisons(self):
        for kind, direct, reverse in (
            ('signed_less', '7c', '7f'), ('signed_less_equal', '7e', '7d'),
            ('unsigned_less', '72', '77'), ('unsigned_less_equal', '76', '73'),
            ('equal', '74', '74'), ('not_equal', '75', '75')
        ):
            with self.subTest(kind=kind):
                check_binary_goto(predicate(kind), region(0, 1), branch('48 39 f7 '+direct+' 02'))
                check_binary_goto(predicate(kind), region(1, 0), branch('48 39 fe '+reverse+' 02'))

    def test_normalized_ge(self):
        for kind, op in [('signed_less_equal', '7e'), ('unsigned_less_equal', '76')]:
            check_binary_goto(predicate(kind, 1, 0), region(1, 0), branch('48 39 fe '+op+' 02'))

    def test_reject_wrong_predicate_width_and_lanes(self):
        for code in ('48 39 fe 7c 02', '48 39 fe 76 02', '48 39 f7 7e 02',
                     '48 39 d6 7e 02', '90 39 fe 7e 02'):
            with self.subTest(code=code), self.assertRaises(ValueError):
                check_binary_goto(predicate('signed_less_equal', 1, 0), region(1, 0), branch(code))

    def test_exit_mapping(self):
        g = branch('48 39 fe 7e 02')
        g['region']['exitRoles'] = {'taken': 5, 'fallthrough': 7}
        with self.assertRaises(ValueError):
            check_binary_goto(predicate('signed_less_equal', 1, 0), region(1, 0), g)
        check_binary_goto(predicate('signed_less', 0, 1), region(1, 0), g)
        g['paths'].pop()
        with self.assertRaises(ValueError):
            check_binary_goto(predicate('signed_less', 0, 1), region(1, 0), g)
