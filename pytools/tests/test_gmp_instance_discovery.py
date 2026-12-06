import importlib.util
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from riscv2x86_py import project_activation_batches as activation
from riscv2x86_py import project_instance_eligibility as eligibility
from riscv2x86_py.compiler_asm_activation import derive as scan
from riscv2x86_py.project_build_records import identity, import_log
from riscv2x86_py.project_compile_context import derive, digest
from riscv2x86_py.project_inspection_pilot import verify_members


def load_discovery():
    directory = Path(__file__).resolve().parents[2] / 'experiment'
    spec = importlib.util.spec_from_file_location('gmp_discovery', directory / 'discover_gmp_instances.py')
    module = importlib.util.module_from_spec(spec)
    with patch.object(sys, 'path', [str(directory), *sys.path]):
        spec.loader.exec_module(module)
    return module


def seal(body, key):
    return {**body, key: identity(body)}


class DiscoveryTests(TestCase):
    def test_frozen_census_and_exact_spelling_reconciliation(self):
        discovery = load_discovery()
        _, sites = discovery.source_sites()
        self.assertEqual(len(sites), 264)
        site = next(row for row in sites if row['status'] == 'review')
        root = Path('/verified-release')
        spelling = {'file': str(root / site['sourcePath']), 'fileDigest': site['sourceDigest'],
                    'beginOffset': site['beginByte'], 'endOffset': site['endByte']}

        def occurrence(index, locations):
            return {'occurrenceIdentity': str(index), 'contextIdentity': f'context-{index}',
                    'translationUnit': f'unit-{index}.c', 'eligibilityIdentity': f'eligibility-{index}',
                    'locationEvidence': locations, 'eligibilityStatus': 'blocked',
                    'firstBlocker': {'detail': 'test'}}

        occurrences = [
            {'instance': {'activationIdentity': str(index), 'kind': 'GCCAsmStmt',
                          'astPath': [index], 'macroLocationPresent': index in (1, 4),
                          'range': ({'begin': {'spellingLoc': {}}, 'end': {'spellingLoc': {}}}
                                    if index == 1 else {'begin': {'spellingLoc': {}}})}}
            for index in range(5)
        ]
        classified, instances = discovery.reconcile(sites, [
            occurrence(0, {'definitionSlice': spelling}),
            occurrence(1, {'definitionSlice': spelling}),
            occurrence(2, {'definitionSlice': {**spelling, 'fileDigest': 'changed'}}),
            occurrence(3, {'expansionTokenSlice': spelling}),
            occurrence(4, {'definitionSlice': spelling}),
        ], occurrences, root)
        matched, = [row for row in classified if row['sourceSiteObservation'] == 'matched']
        self.assertEqual(matched['observedOccurrenceIdentities'], ['0', '1'])
        self.assertEqual([row['sourceSiteStatus'] for row in instances],
                         ['matched', 'matched', 'no-exact-source-site', 'missing-spelling-range',
                          'missing-spelling-range'])

    def test_replayed_partial_batch_retains_inspected_occurrence(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'a.c').write_text('int a;')
            (root / 'b.c').write_text('int b;')
            log = root / 'build.log'
            log.write_text('gcc -c a.c -o a.o\ngcc -c b.c -o b.o\n')
            records = import_log(log, root)
            records_path = root / 'records.json'
            activation.write_new(records_path, records)
            plan = activation.make_plan(records_path, clang=sys.executable, allow_partial=True)
            plan_path = root / 'plan.json'
            activation.write_new(plan_path, plan)
            batch = dict(plan['batches'][0], parentPlanIdentity=plan['planIdentity'], batchIndex=0)
            batch_path = root / 'batch-0000.plan.json'
            activation.write_new(batch_path, batch)
            directory = root / 'batch-0000'
            directory.mkdir()
            first, second = (derive(action) for action in records['actions'])
            compiler = plan['inspectionCompilerDigest']
            asm = scan({'kind': 'TranslationUnitDecl', 'inner': [{'kind': 'GCCAsmStmt'}]},
                       context=first, dependency_identity='dep', compiler_digest=compiler, target='riscv64')
            rows = [
                {'context': first, 'status': 'inspected', 'inspection': {
                    'contextAcquisitionConsistent': True, 'functions': [], 'snapshot': {
                        'compilerDigest': compiler, 'asmActivationInventory': asm,
                        'dependencyManifest': {'dependencyIdentity': 'dep', 'dependencies': []}}}},
                {'context': second, 'status': 'inspection_failed', 'inspection': None,
                 'inspectionFailure': {'detail': 'fixture parse failure'}, 'translationEvaluationBlockers': []},
            ]
            report = seal({'schemaVersion': 'riscv2x86.real-project-context-preflight.v1',
                           'records': rows, 'selection': {'asmInventory': True, 'target': 'riscv64'},
                           'errors': [], 'semanticApproval': False, 'productionAcceptanceComplete': False},
                          'preflightIdentity')
            activation.write_new(directory / 'contexts.json', report)
            activation.write_new(directory / 'summary.json', verify_members(report, batch))
            activation.write_new(directory / 'replay.log', {
                'contextReplayComplete': True, 'buildVariantCount': 2,
                'semanticApproval': False, 'productionAcceptanceComplete': False})
            state = seal({
                'status': 'complete', 'compilerInspectionComplete': False, 'acquisitionComplete': False,
                'independentContextReplayComplete': True, 'semanticApproval': False,
                'productionAcceptanceComplete': False,
                'inputs': {str(batch_path): digest(batch_path), str(records_path): digest(records_path)},
                'inspectionReportDigest': digest(directory / 'contexts.json'),
                'inspectionSummaryDigest': digest(directory / 'summary.json'),
                'replayLogDigest': digest(directory / 'replay.log'),
            }, 'stateIdentity')
            activation.write_new(directory / 'run-status.json', state)
            ledger = activation.summarize(plan_path, root)
            self.assertEqual(ledger['batchStatusCounts'], {'recorded_inspection_partial': 1})
            self.assertFalse(ledger['recordedInspectionAstCoverageComplete'])
            self.assertEqual(ledger['inspectionAstAsmOccurrenceCount'], 1)
            missed, = ledger['batches'][0]['summary']['uninspectedContexts']
            self.assertEqual(missed['contextIdentity'], second['contextIdentity'])
            ledger_path = root / 'ledger.json'
            activation.write_new(ledger_path, ledger)
            result = eligibility.acquire(plan_path, root, ledger_path)
            self.assertEqual(result['occurrenceCount'], 1)
            self.assertFalse(result['endToEndEligibilityAssessed'])
            with self.assertRaisesRegex(ValueError, 'ACQUISITION_REQUIRED'):
                verify_members(report, {**batch, 'allowPartialInspection': False})
