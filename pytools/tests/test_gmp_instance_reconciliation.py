from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

EXPERIMENT = Path(__file__).resolve().parents[2] / 'experiment'
with patch.object(sys, 'path', [str(EXPERIMENT), *sys.path]):
    spec = spec_from_file_location('reconcile_gmp_qualification', EXPERIMENT / 'reconcile_gmp_qualification.py')
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    from refine_gmp_expansion_tokens import resolve, source_coordinate
    from gmp_asm_context_evidence import fingerprints, context_components, outer_control_components
    from diagnose_gmp_ambiguity import compare_pair, checked_bytes, compare_outer


class ReconciliationTests(TestCase):
    @staticmethod
    def outer_candidate(occurrence, statuses, *, context='ctx'):
        row = {'occurrenceIdentity': occurrence, 'contextIdentity': context,
               'mappingStatus': 'ambiguous_position_match', 'candidateBindingIdentities': list(statuses),
               'tokenProvenanceBlocker': 'TOKEN_CONTEXT_MATCH_NOT_BIJECTIVE',
               'originalMacroEditAuthorized': False, 'translationEligibility': 'pending'}
        pairs = [{'bindingIdentity': binding, 'tokens': {'status': 'match'},
                  'operands': {'status': 'match'}, 'compound': {'status': 'match'}, 'compatible': True,
                  'outerControl': {'status': status, 'frameIdentity': 'frames', 'originalFrameRoles': []},
                  'derivedStatement': {'bindingIdentity': binding}}
                 for binding, status in statuses.items()]
        return row, {'occurrenceIdentity': occurrence, 'contextIdentity': context, 'pairs': pairs}

    def test_outer_control_requires_complete_evidence_and_reverse_uniqueness(self):
        assigned = {'contextIdentity': 'ctx', 'occurrenceIdentity': 'original',
                    'derivedStatement': {'bindingIdentity': 'reserved'}}
        candidates = [
            self.outer_candidate('left', {'a': 'match', 'b': 'mismatch'}),
            self.outer_candidate('right', {'a': 'mismatch', 'b': 'match'}),
            self.outer_candidate('occupied', {'reserved': 'match'}),
            self.outer_candidate('contested', {'c': 'match'}),
            self.outer_candidate('unknown', {'c': 'unavailable', 'd': 'match'}),
            self.outer_candidate('two', {'e': 'match', 'f': 'match'}),
            self.outer_candidate('other-context', {'a': 'match'}, context='other'),
        ]
        rows = [assigned, *(row for row, _ in candidates)]
        module.apply_replayed_mappings(rows, {row['occurrenceIdentity']: pair for row, pair in candidates}, {})
        for index, binding in ((1, 'a'), (2, 'b'), (7, 'a')):
            self.assertEqual(rows[index]['mappingStatus'], 'unique_outer_control_match')
            self.assertEqual(rows[index]['derivedStatement']['bindingIdentity'], binding)
            self.assertFalse(rows[index]['originalMacroEditAuthorized'])
            self.assertEqual(rows[index]['translationEligibility'], 'pending')
        self.assertEqual([row['outerControlBlocker'] for row in rows[3:7]], [
            'OUTER_CONTROL_REVERSE_MATCH_NOT_UNIQUE', 'OUTER_CONTROL_REVERSE_MATCH_NOT_UNIQUE',
            'COMPETING_EVIDENCE_INCOMPLETE', 'OUTER_CONTROL_MATCH_NOT_UNIQUE'])

    def test_offline_report_preserves_the_full_roster_and_reseals_it(self):
        outer, evidence = self.outer_candidate('outer', {'new': 'match', 'other': 'mismatch'})
        token, token_evidence = self.outer_candidate('token', {'token-binding': 'mismatch'})
        accepted_token = dict(token, mappingStatus='unique_token_provenance_match',
                              derivedStatement={'bindingIdentity': 'token-binding'})
        accepted_token.pop('tokenProvenanceBlocker')
        missing = {'occurrenceIdentity': 'missing', 'contextIdentity': 'blocked',
                   'mappingStatus': 'derived_evidence_missing'}
        base = {'schemaVersion': 'riscv2x86.gmp-instance-reconciliation.v1',
                'occurrenceCount': 3, 'occurrences': [outer, token, missing],
                'contexts': [{'contextIdentity': 'ctx'}, {'contextIdentity': 'blocked'}],
                'translationQualifiedOccurrenceCount': 0, 'originalMacroEditAuthorizedCount': 0,
                'reconciliationIdentity': 'previous'}
        with TemporaryDirectory() as temp:
            output = Path(temp) / 'reconciliation.json'
            with patch.object(module, 'checked_reconciliation', return_value=(base, {'ctx': [outer, token]})), \
                 patch.object(module, 'replay_context',
                              return_value=([evidence, token_evidence], {'token': accepted_token})):
                self.assertEqual(module.main(['--discovery-dir', temp, '--replay-reconciliation',
                                              'previous.json', '--output', str(output)]), 3)
            result = json.loads(output.read_text())
        self.assertEqual(result['replayedFromReconciliationIdentity'], 'previous')
        self.assertEqual(result.pop('reconciliationIdentity'), module.identity(result))
        self.assertEqual(result['mappingStatusCounts'], {'unique_outer_control_match': 1,
                         'unique_token_provenance_match': 1, 'derived_evidence_missing': 1})
        self.assertEqual(result['occurrences'][-1], missing)
        self.assertNotIn('tokenProvenanceBlocker', result['occurrences'][1])
        self.assertEqual(result['contexts'], base['contexts'])
        self.assertEqual(result['translationQualifiedOccurrenceCount'], 0)
        self.assertEqual(outer['mappingStatus'], 'ambiguous_position_match')

    def test_macro_lines_overloaded_locations_and_physical_edit_boundary(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            original = root / 'example.c'
            src = b'first(x);\nsame(x); same(y);\nmissing(x);\n'
            original.write_bytes(src)
            sha = module.native.bytes_identity

            def occurrence(name, start, text):
                return {'occurrenceIdentity': name, 'contextIdentity': 'context',
                        'translationUnit': str(original), 'enclosingFunction': {'name': 'fn'},
                        'locationEvidence': {'expansionTokenSlice': {
                            'file': str(original), 'fileDigest': sha(src),
                            'beginOffset': start, 'endOffset': start + len(text),
                            'sliceDigest': sha(text),
                        }}}

            rows = [occurrence('first', 0, b'first'),
                    occurrence('same-left', 10, b'same'),
                    occurrence('same-right', 19, b'same'),
                    occurrence('missing', 28, b'missing')]
            body = b'# 1 "example.c" 1\nasm(...);\nasm(...); asm(...);\n\n# 1 "<built-in>"\nasm(...);\n'

            def derived(start, name, owner):
                return {'physicalAstRange': [start, start + 8],
                        'physicalStatementRange': [start, start + 9],
                        'statementDigest': sha(body[start:start + 9]), 'functionAstPath': [owner],
                        'instanceBindingIdentity': name, 'typedOperandContractsComplete': True}

            offsets = [i for i in range(len(body)) if body[i:].startswith(b'asm')]
            candidates = [derived(p, str(i), 7) for i, p in enumerate(offsets)]
            functions = [{'astPath': [7], 'name': 'fn'}]
            actual = module.reconcile(rows, candidates, functions, body, root)
            self.assertEqual([row['mappingStatus'] for row in actual], [
                'unique_position_match', 'ambiguous_position_match', 'ambiguous_position_match',
                'no_position_match'])
            self.assertEqual(actual[0]['derivedStatement']['byteRange'], [offsets[0], offsets[0] + 9])
            self.assertEqual(actual[0]['derivedStatement']['scope'], 'frozen-preprocessed-translation-unit')
            self.assertFalse(any(row['originalMacroEditAuthorized'] for row in actual))
            self.assertTrue(all(row['translationEligibility'] == 'pending' for row in actual))
            original.write_bytes(src + b'\n')
            with self.assertRaisesRegex(ValueError, 'ORIGINAL_EXPANSION_BYTES_CHANGED'):
                module.reconcile(rows, candidates, functions, body, root)

    def test_exact_tokens_resolve_reversed_sites_but_not_identical_statements(self):
        from copy import deepcopy
        from riscv2x86_py.c_preprocessing_tokens import tokens

        with TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'macro.c'
            raw = b'#define M(x) __asm__("" : "+r"(x))\nvoid f(void) { M(x); M(y); }\n'
            source.write_bytes(raw)
            sha = module.native.bytes_identity

            def span(text, start):
                begin = raw.index(text, start)
                return {'file': str(source), 'fileDigest': sha(raw), 'beginOffset': begin,
                        'endOffset': begin + len(text), 'sliceDigest': sha(text)}

            template = span(b'__asm__', 0)
            rows = []
            trace = []
            derived = []
            expanded = b''
            for value in ('x', 'y'):
                invocation = span(('M(' + value + ')').encode(), raw.index(b'void'))
                a = ':'.join(map(str, source_coordinate(invocation)))
                b = ':'.join(map(str, source_coordinate(template)))
                statement = '__asm__("" : "+r"(' + value + '))'
                rows.append({'occurrenceIdentity': value, 'mappingStatus': 'ambiguous_position_match',
                             'originalLocationEvidence': {'definitionSlice': template,
                                                          'expansionTokenSlice': invocation},
                             'candidateBindingIdentities': ['bound-y', 'bound-x']})
                trace.extend(f"token '{token}'\tLoc=<{a} <Spelling={b}>>"
                             for token in tokens(statement))
            for value in ('y', 'x'):
                statement = ('__asm__("" : "+r"(' + value + '))').encode()
                start = len(expanded)
                expanded += statement + b';'
                end = start + len(statement)
                derived.append({
                    'instanceBindingIdentity': 'bound-' + value, 'physicalAstRange': [start, end],
                    'physicalStatementRange': [start, end + 1],
                    'statementDigest': sha(expanded[start:end + 1]),
                    'typedOperandContractsComplete': True})
            same = deepcopy(rows)
            resolve(rows, derived, expanded, '\n'.join(trace), root)
            self.assertEqual([r['derivedStatement']['bindingIdentity'] for r in rows],
                             ['bound-x', 'bound-y'])
            self.assertTrue(all(r['mappingStatus'] == 'unique_token_provenance_match' for r in rows))
            self.assertEqual(rows[0]['derivedStatement']['editApproval'], 'requires-formal-translation-proof')
            resolve(same, derived, expanded.replace(b'(y)', b'(x)'), '\n'.join(trace), root)
            self.assertTrue(all(r['mappingStatus'] == 'ambiguous_position_match' for r in same))

    def test_same_macro_location_and_tokens_use_enclosing_ast_evidence(self):
        from copy import deepcopy
        from riscv2x86_py.c_preprocessing_tokens import tokens

        type_info = {'qualType': 'word', 'desugaredQualType': 'unsigned long'}

        def compound(value, decl_id):
            return {'kind': 'CompoundStmt', 'inner': [
                {'kind': 'VarDecl', 'name': 'tmp', 'id': decl_id, 'type': type_info,
                 'inner': [{'kind': 'IntegerLiteral', 'type': type_info, 'value': value}]},
                {'kind': 'GCCAsmStmt', 'inner': [
                    {'kind': 'DeclRefExpr', 'type': type_info, 'referencedDecl': {
                        'kind': 'VarDecl', 'name': 'tmp', 'id': decl_id, 'type': type_info}}]}]}

        def ast(first, second):
            return {'kind': 'TranslationUnitDecl', 'inner': [
                {'kind': 'FunctionDecl', 'inner': [
                    {'kind': 'CompoundStmt', 'inner': [first, second]}]}]}

        paths = [(0, 0, 0, 1), (0, 0, 1, 1)]
        original = fingerprints(ast(compound('1', '0x1'), compound('2', '0x2')), paths)
        target = fingerprints(ast(compound('2', 'node:3'), compound('1', 'node:4')), paths)
        self.assertEqual(original[paths[0]], target[paths[1]])
        self.assertEqual(original[paths[1]], target[paths[0]])
        self.assertNotEqual(original[paths[0]], original[paths[1]])

        with TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'macro.c'
            src = b'__asm__\nM(tmp)\n'
            source.write_bytes(src)
            sha = module.native.bytes_identity

            def span(begin, end):
                return {'file': str(source), 'fileDigest': sha(src), 'beginOffset': begin,
                        'endOffset': end, 'sliceDigest': sha(src[begin:end])}

            statement = b'__asm__("" : "+r"(tmp))'
            raw = (statement + b';') * 2
            trace = '\n'.join(
                f"token '{token}'\t [LeadingSpace]\tLoc=<{source}:2:1 <Spelling={source}:1:1>>"
                for token in tokens(statement.decode()) * 2)
            derived = []
            for i in range(2):
                start = i * (len(statement) + 1)
                end = start + len(statement)
                derived.append({'instanceBindingIdentity': str(i), 'physicalAstRange': [start, end],
                                'physicalStatementRange': [start, end + 1],
                                'statementDigest': sha(raw[start:end + 1]),
                                'typedOperandContractsComplete': True})
            roster = [{'occurrenceIdentity': key, 'mappingStatus': 'ambiguous_position_match',
                       'originalLocationEvidence': {'definitionSlice': span(0, 7),
                                                    'expansionTokenSlice': span(8, 9)},
                       'candidateBindingIdentities': ['0', '1']} for key in ('left', 'right')]
            kwargs = {'original_contexts': dict(zip(('left', 'right'), original.values())),
                      'derived_contexts': dict(zip(('0', '1'), target.values()))}
            unique = deepcopy(roster)
            resolve(unique, derived, raw, trace, root, **kwargs)
            self.assertEqual([r['derivedStatement']['bindingIdentity'] for r in unique], ['1', '0'])
            self.assertEqual([r['locationTraceCount'] for r in unique], [2, 2])

            for contexts in ({'1': target[paths[1]]},
                             {'0': target[paths[0]], '1': target[paths[0]]}):
                unresolved = deepcopy(roster)
                resolve(unresolved, derived, raw, trace, root,
                        original_contexts=kwargs['original_contexts'], derived_contexts=contexts)
                self.assertTrue(all(r['mappingStatus'] == 'ambiguous_position_match'
                                    for r in unresolved))


    def test_diagnostic_retains_exact_problem_paths_and_independent_pair_comparisons(self):
        expression = {'kind': 'DeclRefExpr', 'referencedDecl': {'kind': 'BindingDecl', 'name': 'a'}}
        ast = {'kind': 'TranslationUnitDecl', 'inner': [{'kind': 'FunctionDecl', 'inner': [
            {'kind': 'CompoundStmt', 'inner': [{'kind': 'GCCAsmStmt', 'inner': [expression]}]}]}]}
        path, = [(0, 0, 0)]
        context, = context_components(ast, [path])
        self.assertEqual(context[1], {})
        self.assertEqual(context[2][0]['reason'], 'ASM_CONTEXT_REFERENCE_UNSUPPORTED')
        self.assertEqual(context[2][0]['path'], [0, 0, 0, 'inner', 0, 'referencedDecl'])
        self.assertEqual(context[2][0]['detail']['kind'], 'BindingDecl')

        raw = b'asm("a")'
        pair = compare_pair({'instanceBindingIdentity': 'a', 'physicalAstRange': [0, len(raw)]},
                            {'compound': {'inner': [{'kind': 'first'}]}},
                            {'compound': {'inner': [{'kind': 'second'}]}},
                            raw, [('asm', '(', '"a"', ')')])
        self.assertEqual(pair['tokens']['status'], 'match')
        self.assertEqual(pair['operands']['status'], 'unavailable')
        self.assertEqual(pair['compound']['firstDifference']['path'], ['inner', 0, 'kind'])
        self.assertFalse(pair['compatible'])

    def test_diagnostic_rejects_modified_artifact(self):
        with TemporaryDirectory() as temp:
            path = Path(temp) / 'artifact'
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'AMBIGUITY_DIAGNOSTIC_ARTIFACT_CHANGED'):
                checked_bytes(path, module.native.bytes_identity(b'original'))


    def test_member_binding_retains_anonymous_record_owner_and_field_contract(self):
        def ast(record_id, field_id, field_type='long', alias='value_struct', members=True):
            field = {'kind': 'FieldDecl', 'id': field_id, 'name': 'value',
                     'type': {'qualType': field_type}}
            record = {'kind': 'RecordDecl', 'tagUsed': 'struct', 'completeDefinition': True,
                      'id': record_id, 'inner': [field] if members else []}
            typedef = {'kind': 'TypedefDecl', 'name': alias, 'inner': [
                {'kind': 'ElaboratedType', 'ownedTagDecl': {'id': record_id, 'kind': 'RecordDecl'}}]}
            func = {'kind': 'FunctionDecl', 'inner': [{'kind': 'CompoundStmt', 'inner': [
                {'kind': 'GCCAsmStmt', 'inner': [{'kind': 'MemberExpr', 'name': 'value',
                 'type': {'qualType': 'long'}, 'referencedMemberDecl': field_id}]}]}]}
            return {'kind': 'TranslationUnitDecl', 'inner': [record, typedef, func]}

        path = (2, 0, 0)
        original = fingerprints(ast('0x1', '0x2'), [path])
        other = fingerprints(ast('node:3', 'node:4'), [path])
        self.assertTrue(original)
        self.assertEqual(original, other)
        self.assertNotEqual(original, fingerprints(ast('node:3', 'node:4', 'int'), [path]))
        self.assertNotEqual(original, fingerprints(ast('node:3', 'node:4', alias='other'), [path]))
        invalid, = context_components(ast('0x1', '0x2', members=False), [path])
        self.assertEqual(invalid[2][0]['reason'], 'ASM_CONTEXT_MEMBER_DECL_UNRESOLVED')

    def test_outer_branch_diagnostic_distinguishes_identical_local_asm(self):
        statement = {'kind': 'CompoundStmt', 'inner': [{'kind': 'GCCAsmStmt'}]}
        condition = {'kind': 'IntegerLiteral', 'value': '1', 'type': {'qualType': 'int'}}
        tree = {'kind': 'TranslationUnitDecl', 'inner': [{'kind': 'FunctionDecl', 'inner': [
            {'kind': 'CompoundStmt', 'inner': [{'kind': 'IfStmt', 'hasElse': True,
                                               'inner': [condition, statement, statement]}]}]}]}
        paths = [(0, 0, 0, 1, 0), (0, 0, 0, 2, 0)]
        evidence = dict(outer_control_components(tree, paths))
        self.assertEqual(compare_outer(evidence[paths[0]], evidence[paths[0]])['status'], 'match')
        difference = compare_outer(evidence[paths[0]], evidence[paths[1]])
        self.assertEqual(difference['status'], 'mismatch')
        self.assertEqual(difference['firstDifference']['path'], [0, 'role'])
        self.assertEqual(difference['originalFrameRoles'], [['IfStmt', 'then']])
        self.assertEqual(difference['derivedFrameRoles'], [['IfStmt', 'else']])
