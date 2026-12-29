"""Static scoped fence replay, without claiming physical ordering or execution."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace as NS
import unittest

from riscv2x86_py import closed_program, fence_context, l2_fence_interface
from riscv2x86_py.l2_effect_proof import identity as fact_id
from riscv2x86_py.l3_trace_support import identity, digest


class ClosedInterfaceTests(unittest.TestCase):
    def replay(self, before=3, after=3, fault=None):
        with TemporaryDirectory() as root:
            work = Path(root)
            source = work / 'unit.c'
            target = work / 'candidate-staging/unit.c'
            target.parent.mkdir()
            report = work / 'report.json'
            source.write_text('source')
            target.write_text('target')
            report.write_text('{}')
            code = (15 | before << 24 | after << 20).to_bytes(4, 'little')
            order = fence_context._closed_order(code)
            fid = 'fragment:probe'
            scope = fence_context.ClosedFenceContext(digest(source), fid, 'probe',
                        order, [('main','probe')]).scope()
            fragment = dict(id=fid, enclosingFunction='probe', isVolatile=True,
                            inputs=[], outputs=[], clobbers=['memory'])
            a = dict(l2PatternKind='fence', proofStatus='approved', planId='plan',
                     architectureSemanticsPreserved=True, shellSemanticsPreserved=True,
                     rendererSemanticContractId=fence_context.MFENCE, sourceFragmentId=fid,
                     proofIdentity=identity('proof'), constraintsId='bound:'+scope['scopeIdentity'],
                     replacementDigest=identity('edit'), orderingProofScope=scope)
            facts = dict(complete=True, proofIdentity=a['proofIdentity'], fragmentId=fid,
                         constraintIdentity=a['constraintsId'], planIdentity='plan', shellRelation={})
            a['l2EffectProofFacts'] = dict(facts, factsIdentity=fact_id(facts))
            finding = dict(approvalArtifact=a, fragment=fragment, sourceDigest=digest(source),
                           machineCodeHex=code.hex(), translationOutcome='emitted',
                           rewriteBeginOffset=0, rewriteEndOffset=6, l2SemanticProfile={'patternKind':'fence'})
            edit = NS(relative_path='unit.c', before_file_digest=digest(source),
                      after_file_digest=digest(target), begin_offset=0, end_offset=6)
            binaries = {k:identity(k) for k in ('source','target')}
            artifacts = {k:NS(artifact_digest=v) for k,v in binaries.items()}
            plan = NS(experiment_contract_id=closed_program.CONTRACT, profile=NS(value='microarch'))
            data = dict(context=scope, sysroot='/sysroot', binaryDigests=binaries,
                        inputs={str(p):digest(p) for p in (source, target, report)})
            data['requirementIdentity'] = identity(dict(contract=closed_program.CONTRACT, build=data))
            if fault == 'receipt': data['requirementIdentity'] = identity('bad')
            (work/'closed-build.json').write_text(json.dumps(data))
            replacement = '__asm__ volatile ("mfence" :  :  : "memory");'
            if fault == 'plan': plan.experiment_contract_id = 'foreign'
            if fault == 'binary': artifacts['target'].artifact_digest = identity('other')
            if fault == 'scope': scope['requiredPairs'] = []
            if fault == 'proof': a['proofIdentity'] = identity('other')
            if fault == 'edit': target.write_text('changed')
            if fault == 'report': report.write_text('changed')
            if fault == 'instruction': finding['machineCodeHex'] = '0f100000'
            if fault == 'io': finding['machineCodeHex'] = '0f00f00f'
            if fault == 'shell': fragment['clobbers'] = []
            if fault == 'replacement': replacement = 'nop'
            if fault == 'sidecar': a['l2AuthoritySidecar'] = {'complete':True}
            return l2_fence_interface.replay_closed(finding, source, report, work,
                                                    edit, replacement, plan, artifacts)

    def test_all_ordinary_masks(self):
        for source in (1,2,3):
            for target in (1,2,3):
                with self.subTest(source=source, target=target):
                    self.assertTrue(self.replay(source,target).startswith('sha256:'))

    def test_invalid_evidence(self):
        for fault in ('receipt','plan','binary','scope','proof','edit','report',
                      'instruction','io','shell','replacement','sidecar'):
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                self.replay(fault=fault)
