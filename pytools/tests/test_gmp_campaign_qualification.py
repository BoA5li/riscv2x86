from pathlib import Path
from types import SimpleNamespace
import sys
from unittest import TestCase
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    import qualify_gmp_campaign as campaign


class CampaignQualificationTests(TestCase):
    def test_route_requires_exact_producer_and_ordered_link_chain(self):
        def output(name):
            return {'path': name, 'resolvedPath': name, 'digest': 'digest-' + name}

        def action(name, start, finish):
            return {'actionIdentity': name, 'observedInvocationInterval': {'start': start, 'finish': finish}}

        producer = dict(action('selected', 1, 4), observedCompileInputs={'sourceDigest': 'unit'})
        obj = dict(output('unit.o'), argumentIndex=4)
        library = {'action': action('lib', 5, 9), 'inputs': [obj], 'originalOutput': output('lib.so')}
        entry = {'action': action('test', 10, 20), 'originalOutput': output('test.elf')}
        side = ({}, {campaign.output_key(obj): [producer]}, [(library, 'lib.so.1')],
                {campaign.output_key(library['originalOutput']): [(entry, ['test-source'])]}, [], [])
        with patch.object(campaign.evaluation, 'producer', return_value=(obj, {'action': producer})) as select:
            self.assertFalse(campaign.routes(side, 'unit', source_action='different-variant'))
            routes = campaign.routes(side, 'unit', source_action='selected')
            select.assert_called_once_with(library, [producer], 'unit', required_action='selected', variant_of=None)
            self.assertEqual(routes[0]['objectArgumentIndex'], 4)
            self.assertEqual(len(campaign.pair_routes(routes, routes)), 1)
            changed_test = dict(routes[0]['tests'][0], orderedTestSourceDigests=['different-test'])
            self.assertFalse(campaign.pair_routes(routes, [dict(routes[0], tests=[changed_test])]))
            entry['action']['observedInvocationInterval']['start'] = 8
            self.assertFalse(campaign.routes(side, 'unit', source_action='selected')[0]['tests'])

    def test_edit_scope_rederives_range_and_rejects_overlap(self):
        context = {'contextIdentity': 'ctx', 'sourcePath': 'unit.c'}
        receipt = {'context': context, 'analysisInputIdentity': 'input'}
        bundle = {'nativeInputReceiptPath': 'receipt'}
        raw = b'first;second;'
        byte_id = campaign.native.bytes_identity

        def candidate(key, start, stop):
            return {'instanceBindingIdentity': key, 'physicalStatementRange': [start, stop],
                    'statementDigest': byte_id(raw[start:stop]), 'typedOperandContractsComplete': True}

        first, second = candidate('a', 0, 6), candidate('b', 6, 13)
        summary = {'contextIdentity': 'ctx', 'analysisInputIdentity': 'input',
                   'bindingBundle': 'bundle', 'bindingBundleDigest': 'digest'}

        def row(item):
            return {'occurrenceIdentity': item['instanceBindingIdentity'], 'translationUnit': 'unit.c',
                    'derivedStatement': campaign.checked_statement(item, raw)}

        records = {'records': [first, second]}
        with patch.object(campaign.deployment, 'snapshot', return_value={'path': 'bundle', 'digest': 'digest'}), \
             patch.object(campaign.deployment, 'read', side_effect=[bundle, receipt] * 3), \
             patch.object(campaign.binding, 'validate_artifacts', return_value=(records, {})), \
             patch.object(campaign.native, 'validate_artifacts', return_value={'inputBytes': raw}):
            _, statements, _ = campaign.inspect_edits(summary, [row(second), row(first)])
            self.assertEqual(list(statements), ['a', 'b'])
            tampered = row(second)
            tampered['derivedStatement']['statementDigest'] = 'wrong'
            with self.assertRaisesRegex(ValueError, 'EDIT_RANGE_MISMATCH'):
                campaign.inspect_edits(summary, [tampered])
            records['records'][1] = overlapping = candidate('b', 5, 13)
            with self.assertRaisesRegex(ValueError, 'OR_OVERLAP'):
                campaign.inspect_edits(summary, [row(first), row(overlapping)])

    def test_accounting_retains_unmapped_and_only_qualifies_scoped_typed_rows(self):
        items = [
            {'occurrenceIdentity': name, 'contextIdentity': context, 'mappingStatus': status}
            for name, context, status in (
                ('good', 'one', 'unique_outer_control_match'),
                ('untyped', 'one', 'unique_position_match'),
                ('missing', 'two', 'derived_evidence_missing'),
            )
        ]
        base = {'contexts': [{'contextIdentity': key} for key in ('one', 'two')],
                'occurrences': items, 'reconciliationIdentity': 'identity'}
        action = {'actionIdentity': 'compile', 'exitStatusObserved': True, 'observedReturnCode': 0}
        context = {'originalAction': action, 'sourceDigest': 'unit'}
        side = ({'compile': action}, {}, [], {}, [], [])
        route = [{'tests': ['entry'], 'object': {'path': 'unit.o'}}]
        args = SimpleNamespace(discovery_dir=Path('.'), reconciliation='reconciliation',
                               source_test_records=[], target_library_records=[], target_test_records=[])
        with patch.object(campaign, 'checked_reconciliation', return_value=(base, {})), \
             patch.object(campaign, 'source_capture', return_value='source'), \
             patch.object(campaign, 'capture_side', return_value=side), \
             patch.object(campaign, 'inspect_edits', return_value=(context, {
                 'good': {'typedOperandContractsComplete': True},
                 'untyped': {'typedOperandContractsComplete': False},
             }, {})), patch.object(campaign, 'routes', return_value=route), \
             patch.object(campaign, 'pair_routes', return_value=['pair']):
            report = campaign.qualify(args)
        self.assertEqual(report['occurrenceCount'], 3)
        self.assertEqual(report['checkedDerivedStatementCount'], 2)
        self.assertEqual(report['readyForOriginalTranslationTrialCount'], 1)
        self.assertEqual(report['occurrences'][1]['status'], 'typed_operand_contract_required')
        self.assertEqual(report['occurrences'][2]['status'], 'reconciliation_evidence_required')
        self.assertFalse(report['translationPerformed'])
