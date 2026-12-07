"""Disambiguate CPP asm statements using independently recorded Clang token locations."""
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess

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


def resolve(rows, derived, raw, trace, cwd):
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
    for row in ambiguous:
        occurrence = row['occurrenceIdentity']
        signatures = traces.get(keys.get(occurrence), ())
        identities = row['candidateBindingIdentities']
        if len(signatures) != 1:
            unknown.update(identities)
            continue
        matches = []
        for key in identities:
            candidate = pool[key]
            begin, end = candidate['physicalAstRange']
            try:
                signature = tuple(tokens(raw[begin:end].decode('utf-8')))
            except (ValueError, UnicodeError):
                unknown.add(key)
                continue
            if signature == signatures[0]:
                matches.append(key)
                reverse[key].add(occurrence)
        if not matches:
            unknown.update(identities)
        possible[occurrence] = matches
    for row in ambiguous:
        occurrence = row['occurrenceIdentity']
        matches = possible.get(occurrence, ())
        row['tokenMatchedBindingIdentities'] = list(matches)
        if len(matches) != 1 or matches[0] in unknown or len(reverse[matches[0]]) != 1:
            continue
        selected = pool[matches[0]]
        start, stop = selected['physicalStatementRange']
        if not 0 <= start < stop <= len(raw) or bytes_identity(raw[start:stop]) != selected['statementDigest']:
            raise ValueError('DERIVED_STATEMENT_BYTES_CHANGED')
        row.update(mappingStatus='unique_token_provenance_match', tokenProvenance={
            'expansion': list(keys[occurrence][0]), 'spelling': list(keys[occurrence][1]),
            'scope': 'clang-provenance-and-exact-gcc-derived-asm-token-match',
        }, derivedStatement={
            'bindingIdentity': selected['instanceBindingIdentity'], 'byteRange': [start, stop],
            'statementDigest': selected['statementDigest'], 'scope': 'frozen-preprocessed-translation-unit',
            'typedOperandContractsComplete': selected['typedOperandContractsComplete'],
            'editApproval': 'requires-formal-translation-proof',
        })


def acquire(rows, derived, raw, context, report_path, report_digest, output, timeout):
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
        resolve(rows, derived, raw, text, cwd)
    return evidence
