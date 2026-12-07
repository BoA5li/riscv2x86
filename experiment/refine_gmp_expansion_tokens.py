"""Disambiguate CPP asm statements using independently recorded Clang token locations."""
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess

from gmp_asm_context_evidence import checked_original_fingerprints, derived_fingerprints

from riscv2x86_py.c_preprocessing_tokens import tokens
from riscv2x86_py.compiler_call_dependencies import validate as validate_dependencies
from riscv2x86_py.project_compile_context import digest, read_content, validate as validate_context
from riscv2x86_py.project_native_input import bytes_identity

TOKEN = re.compile(r"^\S+ '(.*)'\s+.*?Loc=<(.*)>\s*$")
LOCATION = re.compile(r'^(.+):([1-9]\d*):([1-9]\d*)$')
ASM = {'asm', '__asm', '__asm__'}
ERROR = re.compile(r'^(?:.*:\d+:\d+: |clang(?:-[\w.]+)?: )?(?:fatal )?error:', re.M)


def coordinate(text, cwd):
    match = LOCATION.fullmatch(text)
    if not match or match[1].startswith('<'):
        return None
    return str((cwd / match[1]).resolve()), int(match[2]), int(match[3])


def source_coordinate(span):
    raw = read_content(span['file'])
    start, end = span['beginOffset'], span['endOffset']
    if (bytes_identity(raw) != span['fileDigest'] or not 0 <= start < end <= len(raw)
            or bytes_identity(raw[start:end]) != span['sliceDigest']):
        raise ValueError('EXPANSION_TOKEN_SOURCE_BYTES_CHANGED')
    return (str(Path(span['file']).resolve()), raw.count(b'\n', 0, start) + 1,
            start - raw.rfind(b'\n', 0, start))


def asm_traces(text, cwd, wanted):
    """Read complete asm token sequences, located by invocation and spelling."""
    result = defaultdict(list)
    active, provenance, depth = None, None, 0
    for line in text.splitlines():
        match = TOKEN.fullmatch(line)
        if not match:
            if active is not None:
                active = None
            continue
        spelling, location = match.groups()
        if spelling in ASM:
            display, separator, definition = location.partition(' <Spelling=')
            provenance = (coordinate(display, cwd),
                          coordinate(definition.removesuffix('>'), cwd) if separator else None)
            active = [spelling] if provenance in wanted else None
            depth = 0
            continue
        if active is None:
            continue
        if depth == 0 and spelling not in ('(', 'volatile', '__volatile', '__volatile__', 'goto',
                                           'inline', '__inline', '__inline__'):
            active = None
            continue
        active.append(spelling)
        if spelling == '(':
            depth += 1
        elif spelling == ')':
            depth -= 1
            if depth == 0:
                result[provenance].append(tuple(active))
                active = None
    return result


def checked_statement(candidate, raw):
    start, stop = candidate['physicalStatementRange']
    if not 0 <= start < stop <= len(raw) or bytes_identity(raw[start:stop]) != candidate['statementDigest']:
        raise ValueError('DERIVED_STATEMENT_BYTES_CHANGED')
    return {
        'bindingIdentity': candidate['instanceBindingIdentity'], 'byteRange': [start, stop],
        'statementDigest': candidate['statementDigest'], 'scope': 'frozen-preprocessed-translation-unit',
        'typedOperandContractsComplete': candidate['typedOperandContractsComplete'],
        'editApproval': 'requires-formal-translation-proof',
    }


def resolve(rows, derived, raw, trace, cwd, *, original_contexts=None, derived_contexts=None):
    ambiguous = [row for row in rows if row['mappingStatus'] == 'ambiguous_position_match']
    keys = {}
    for row in ambiguous:
        evidence = row['originalLocationEvidence']
        if all(evidence.get(key) for key in ('expansionTokenSlice', 'definitionSlice')):
            keys[row['occurrenceIdentity']] = (
                source_coordinate(evidence['expansionTokenSlice']),
                source_coordinate(evidence['definitionSlice']))
    traces = asm_traces(trace, cwd, set(keys.values()))
    pool = {row['instanceBindingIdentity']: row for row in derived}
    possible = {}
    reverse = defaultdict(set)
    unknown = set()
    refined = set()
    for row in ambiguous:
        occurrence = row['occurrenceIdentity']
        signatures = traces.get(keys.get(occurrence), ())
        identities = row['candidateBindingIdentities']
        contextual = len(signatures) > 1
        row['locationTraceCount'] = len(signatures)
        source = (original_contexts or {}).get(occurrence)
        if not signatures or (contextual and source is None):
            row['tokenProvenanceBlocker'] = ('NO_LOCATION_TRACE' if not signatures else
                                             'ORIGINAL_AST_CONTEXT_UNAVAILABLE')
            unknown.update(identities)
            continue
        matches = []
        missing_candidate_evidence = False
        trace_tokens = set(signatures)
        for key in identities:
            candidate = pool[key]
            begin, end = candidate['physicalAstRange']
            try:
                signature = tuple(tokens(raw[begin:end].decode('utf-8')))
            except (ValueError, UnicodeError):
                missing_candidate_evidence = True
                continue
            if signature not in trace_tokens:
                continue
            if contextual:
                target = (derived_contexts or {}).get(key)
                if target is None:
                    missing_candidate_evidence = True
                    continue
                if target != source:
                    continue
            matches.append(key)
            reverse[key].add(occurrence)
        if contextual and matches:
            refined.add(occurrence)
        if missing_candidate_evidence:
            row['tokenProvenanceBlocker'] = 'DERIVED_CANDIDATE_EVIDENCE_UNAVAILABLE'
            unknown.update(identities)
        elif not matches:
            row['tokenProvenanceBlocker'] = ('NO_ASM_TOKEN_AND_CONTEXT_MATCH'
                                             if contextual else 'NO_EXACT_ASM_TOKEN_MATCH')
            unknown.update(identities)
        possible[occurrence] = matches
    for row in ambiguous:
        occurrence = row['occurrenceIdentity']
        matches = possible.get(occurrence, ())
        row['tokenMatchedBindingIdentities'] = list(matches)
        if len(matches) != 1 or matches[0] in unknown or len(reverse[matches[0]]) != 1:
            if matches and 'tokenProvenanceBlocker' not in row:
                row['tokenProvenanceBlocker'] = 'TOKEN_CONTEXT_MATCH_NOT_BIJECTIVE'
            continue
        row.update(mappingStatus='unique_token_provenance_match', tokenProvenance={
            'expansion': list(keys[occurrence][0]), 'spelling': list(keys[occurrence][1]),
            'scope': ('clang-provenance-and-exact-gcc-derived-asm-token-and-ast-context-match'
                      if occurrence in refined else 'clang-provenance-and-exact-gcc-derived-asm-token-match'),
        }, derivedStatement=checked_statement(pool[matches[0]], raw))
        if occurrence in refined:
            operands, compound = original_contexts[occurrence]
            row['tokenProvenance']['operandContextIdentity'] = operands
            row['tokenProvenance']['enclosingCompoundIdentity'] = compound


def acquire(rows, derived, raw, context, report_path, report_digest, output, timeout, *, derived_ast):
    output.mkdir()
    if digest(report_path) != report_digest:
        raise ValueError('EXPANSION_TOKEN_DISCOVERY_REPORT_CHANGED')
    report = json.loads(read_content(report_path))
    inspected, = (r for r in report['records']
                  if r['context']['contextIdentity'] == context['contextIdentity'])
    manifest = inspected['inspection']['snapshot']['dependencyManifest']
    if inspected['context'] != context:
        raise ValueError('EXPANSION_TOKEN_CONTEXT_MISMATCH')
    validate_context(context)
    validate_dependencies(manifest)
    if any(os.environ.get(key, '') != value for key, value in manifest['searchEnvironment'].items()):
        raise ValueError('EXPANSION_TOKEN_INSPECTION_ENVIRONMENT_MISMATCH')
    command = manifest['compilerCommand']
    if command[-4:] != ['-fsyntax-only', '-Xclang', '-ast-dump=json', context['sourcePath']]:
        raise ValueError('EXPANSION_TOKEN_COMPILER_RECIPE_MISMATCH')
    argv = [*command[:-4], '-fsyntax-only', '-Xclang', '-dump-tokens', context['sourcePath']]
    cwd = Path(context['workingDirectory'])
    # The original inspection ran in the recorded project command directory.
    with (output / 'tokens.stderr').open('xb') as stderr, (output / 'compiler.stdout').open('xb') as stdout:
        run = subprocess.run(argv, cwd=cwd, stdout=stdout, stderr=stderr, timeout=timeout, check=False)
    token_path = output / 'tokens.stderr'
    trace = read_content(token_path)
    validate_context(context)
    validate_dependencies(manifest)
    if digest(report_path) != report_digest:
        raise ValueError('EXPANSION_TOKEN_DISCOVERY_REPORT_CHANGED')
    evidence = {'command': argv, 'directory': str(cwd), 'returnCode': run.returncode,
                'tokenTrace': str(token_path), 'tokenTraceDigest': bytes_identity(trace)}
    text = trace.decode('utf-8')
    if run.returncode:
        evidence['blocker'] = 'EXPANSION_TOKEN_COMPILER_FAILED'
    elif ERROR.search(text):
        evidence['blocker'] = 'EXPANSION_TOKEN_COMPILER_DIAGNOSTICS'
    else:
        ast_path = output / 'original-ast.json'
        stderr_path = output / 'original-ast.stderr'
        with ast_path.open('xb') as stdout, stderr_path.open('xb') as stderr:
            ast_run = subprocess.run(command, cwd=cwd, stdout=stdout, stderr=stderr,
                                     timeout=timeout, check=False)
        evidence['originalAst'] = {'command': command, 'returnCode': ast_run.returncode,
                                   'path': str(ast_path), 'digest': digest(ast_path),
                                   'diagnosticPath': str(stderr_path), 'diagnosticDigest': digest(stderr_path)}
        validate_context(context)
        validate_dependencies(manifest)
        if digest(report_path) != report_digest or digest(token_path) != evidence['tokenTraceDigest']:
            raise ValueError('EXPANSION_TOKEN_INPUT_CHANGED')
        original = {}
        derived_contexts = {}
        if ast_run.returncode:
            evidence['astContextBlocker'] = 'ORIGINAL_AST_COMPILER_FAILED'
        else:
            snapshot = inspected['inspection']['snapshot']['asmActivationInventory']
            original = checked_original_fingerprints(json.loads(read_content(ast_path)),
                                                      snapshot, context, manifest, rows)
            derived_contexts = derived_fingerprints(derived_ast, derived, rows)
        resolve(rows, derived, raw, text, cwd, original_contexts=original,
                derived_contexts=derived_contexts)
    return evidence
