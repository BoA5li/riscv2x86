"""Collect exact retained program bytes for proof development, never approval.

This intentionally does not invoke old/new semantic validators or external
tools. A historical result is an analysis selector, not current evidence.
Only schema-defined references are followed; no recursive source-tree search.
"""
import base64
import hashlib
import json
from pathlib import Path

from .native_audit_evidence import strict_json

SCHEMA = 'riscv2x86.program-proof-analysis-inputs.v1'
CHUNK = 1024 * 1024


def _digest(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def collect(assessment_path, output, *, max_bytes=256 * 1024 * 1024):
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError('PROOF_INPUT_BYTE_BUDGET_INVALID')
    output = Path(output).absolute()
    if output.is_symlink():
        raise ValueError('PROOF_INPUT_OUTPUT_LINK_UNSUPPORTED')
    output.mkdir(parents=True, exist_ok=False)
    rows = []; selected = {}; used = 0

    def read(path, role, reference=None):
        nonlocal used
        path = Path(path)
        if not path.is_absolute():
            raise ValueError('PROOF_INPUT_ABSOLUTE_PATH_REQUIRED')
        resolved = path.resolve(strict=True)
        if not resolved.is_file():
            raise ValueError('PROOF_INPUT_REGULAR_FILE_REQUIRED')
        previous = selected.get(str(path))
        # Even duplicate selectors must agree with their recorded expectation.
        if previous is not None:
            if reference is not None and any(reference.get(k) != previous[k]
                                             for k in ('path', 'resolvedPath', 'digest')):
                raise ValueError('PROOF_INPUT_REFERENCE_CONFLICT')
            previous['roles'].append(role)
            return previous['_raw']
        remaining = max_bytes - used
        if path.stat().st_size > remaining:
            raise ValueError('PROOF_INPUT_BYTE_BUDGET_EXCEEDED')
        with path.open('rb') as stream:
            raw = stream.read(remaining + 1)
        if len(raw) > remaining:
            raise ValueError('PROOF_INPUT_BYTE_BUDGET_EXCEEDED')
        if path.resolve(strict=True) != resolved:
            raise ValueError('PROOF_INPUT_RESOLUTION_CHANGED')
        row = {'path': str(path), 'resolvedPath': str(resolved), 'digest': _digest(raw)}
        if reference is not None and any(reference.get(k) != row[k] for k in row):
            raise ValueError('PROOF_INPUT_REFERENCE_CHANGED:' + str(path))
        number = len(rows); parts = []
        for index, offset in enumerate(range(0, len(raw), CHUNK)):
            part = '%06d.part-%06d.b64.txt' % (number, index)
            (output / part).write_bytes(base64.encodebytes(raw[offset:offset + CHUNK]))
            parts.append(part)
        row.update(roles=[role], bytes=len(raw), parts=parts, _raw=raw)
        rows.append(row); selected[str(path)] = row; used += len(raw)
        return raw

    def document(reference, role):
        if not isinstance(reference, dict) or set(reference) != {'path', 'resolvedPath', 'digest'}:
            raise ValueError('PROOF_INPUT_REFERENCE_SCHEMA_INVALID')
        value = strict_json(read(reference['path'], role, reference))
        if not isinstance(value, dict):
            raise ValueError('PROOF_INPUT_DOCUMENT_REQUIRED')
        return value

    def require(value, schema):
        if value.get('schemaVersion') != schema:
            raise ValueError('PROOF_INPUT_SCHEMA_INVALID:' + schema)

    assessment = strict_json(read(str(Path(assessment_path).resolve(strict=True)), 'assessment'))
    require(assessment, 'riscv2x86.original-api-assessment.v1')
    inputs = document(assessment['inputs'], 'assessment-inputs')
    require(inputs, 'riscv2x86.original-api-assessment-input.v1')
    project = document(inputs['project'], 'project')
    require(project, 'riscv2x86.original-project-evaluation.v1')
    bridge = document(assessment['evaluation'], 'original-evaluation')
    require(bridge, 'riscv2x86.native-original-evaluation.v1')
    result = document(bridge['evaluationResult'], 'evaluation-result')
    require(result, 'riscv2x86.evaluation-result.v2')
    if bridge['inputs']['run'] != inputs['run']:
        raise ValueError('PROOF_INPUT_RUN_JOIN_MISMATCH')
    run = document(inputs['run'], 'original-run')
    translation = document(run['translation'], 'translation')
    for key in ('report', 'attemptArchive', 'candidateManifest'):
        if key in translation:
            document(translation[key], 'translation-' + key)
    if 'boundRequest' in bridge:
        document(bridge['boundRequest'], 'bound-request')
    for side in ('source', 'target'):
        artifact = result[side + 'ProgramArtifact']
        path = Path(artifact['artifact_path'])
        build = strict_json(read(str(path.parent / (path.name + '.project') / 'result.json'),
                                 side + '-build-receipt'))
        require(build, 'riscv2x86.original-project-build.v1')
        if (build['side'] != side or
                build['projectEvaluationIdentity'] != project['projectEvaluationIdentity'] or
                build['program']['path'] != artifact['artifact_path'] or
                build['program']['digest'] != artifact['artifact_digest']):
            raise ValueError('PROOF_INPUT_BUILD_JOIN_MISMATCH')
        for key in ('input', 'object', 'library', 'program'):
            ref = build[key]
            read(ref['path'], side + '-' + key, ref)
        for kind in ('entry', 'library'):
            for index, ref in enumerate(project['profiles'][side][kind]['inputs']):
                expected = {k: ref[k] for k in ('path', 'resolvedPath', 'digest')}
                read(ref['path'], '%s-%s-input-%06d' % (side, kind, index), expected)
    # Close byte/path consistency at the end. No stat-only reuse, including
    # same-size/same-mtime edits. The collector never upgrades an old receipt.
    for row in rows:
        path = Path(row['path'])
        with path.open('rb') as stream:
            fresh = stream.read(row['bytes'] + 1)
        if (str(path.resolve(strict=True)) != row['resolvedPath'] or
                len(fresh) != row['bytes'] or _digest(fresh) != row['digest']):
            raise ValueError('PROOF_INPUT_CHANGED_DURING_COLLECTION')
    body = {'schemaVersion': SCHEMA,
            'files': [{k: v for k, v in row.items() if k != '_raw'} for row in rows],
            'fileCount': len(rows), 'totalBytes': used, 'chunkBytes': CHUNK,
            'scope': 'retained-byte-analysis-inputs-not-current-validation-or-proof',
            'historicalVerifierAcceptedAsCurrent': False,
            'programProofProduced': False, 'semanticApproval': False}
    (output / 'manifest.json').write_text(json.dumps(body, indent=2) + '\n', encoding='utf-8')
    return body
