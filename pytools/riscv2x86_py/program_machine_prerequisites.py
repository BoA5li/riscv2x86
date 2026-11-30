"""Analyze retained project images without repeating project execution.

Historical receipts select bytes only. They are not accepted as current
validation, and no result from this module discharges a program obligation.
"""
from pathlib import Path

from . import native_captured_deployment as d
from .native_external_providers import checked
from .native_verifier_manifest import current, compare
from . import program_machine_inventory as machines


def derive(manifest_path, symbol):
    if not isinstance(symbol, str) or not symbol:
        raise ValueError('MACHINE_ANALYSIS_FUNCTION_SYMBOL_REQUIRED')
    manifest_ref = d.snapshot(manifest_path)
    manifest = d.read(manifest_path)
    if (manifest.get('schemaVersion') != 'riscv2x86.program-proof-analysis-inputs.v1'
            or manifest.get('scope') != 'retained-byte-analysis-inputs-not-current-validation-or-proof'):
        raise ValueError('MACHINE_ANALYSIS_INPUT_MANIFEST_INVALID')
    refs = [manifest_ref]; selected = {}
    for role in ('project', 'source-build-receipt', 'target-build-receipt'):
        rows = [r for r in manifest['files'] if role in r['roles']]
        if len(rows) != 1:
            raise ValueError('MACHINE_ANALYSIS_ROLE_NOT_UNIQUE:' + role)
        ref = {k: rows[0][k] for k in ('path', 'resolvedPath', 'digest')}
        d.verify_snapshot(ref); refs.append(ref)
        selected[role] = d.read(ref['path'])
    spec = selected['project']
    checked(spec, 'projectEvaluationIdentity')
    if spec.get('schemaVersion') != 'riscv2x86.original-project-evaluation.v1':
        raise ValueError('MACHINE_ANALYSIS_PROJECT_SCHEMA_INVALID')
    verifier = current(); rows = []
    for side in ('source', 'target'):
        build = selected[side + '-build-receipt']; checked(build, 'projectBuildIdentity')
        if (build.get('schemaVersion') != 'riscv2x86.original-project-build.v1'
                or build['projectEvaluationIdentity'] != spec['projectEvaluationIdentity']
                or build['side'] != side):
            raise ValueError('MACHINE_ANALYSIS_BUILD_JOIN_MISMATCH')
        refs.extend(build[k] for k in ('input', 'object', 'library', 'program'))
        d.verify_snapshots(refs)
        actual, content = d.snapshot_content(build['library']['path'])
        if actual != build['library']:
            raise ValueError('MACHINE_ANALYSIS_IMAGE_CHANGED')
        machine = d.parse(content)['machine']
        if machine != spec['profiles'][side]['machine']:
            raise ValueError('MACHINE_ANALYSIS_ARCHITECTURE_MISMATCH')
        backend = machines.decoder(machine)
        facts = machines.derive(content.raw, symbol)
        for ref in backend.values():
            if isinstance(ref, dict):
                d.verify_snapshot(ref)
        rows.append({'side': side, 'library': actual, 'decoder': backend, 'facts': facts})
    d.verify_snapshots(refs); compare(verifier, current())
    return d.seal({'schemaVersion': 'riscv2x86.retained-machine-prerequisite-analysis.v1',
                   'manifest': manifest_ref, 'projectEvaluationIdentity': spec['projectEvaluationIdentity'],
                   'symbol': symbol, 'verifier': verifier, 'functions': rows,
                   'historicalVerifierAcceptedAsCurrent': False, 'programProofProduced': False,
                   'semanticApproval': False, 'productionAcceptanceComplete': False,
                   'scope': 'retained-build-machine-prerequisites-not-current-program-validation'},
                  'analysisIdentity')


def acquire(manifest_path, symbol, output):
    import json
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise FileExistsError(str(output))
    value = derive(manifest_path, symbol)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')
    return check(output)


def check(path):
    value = d.read(path); checked(value, 'analysisIdentity')
    if value != derive(value['manifest']['path'], value['symbol']):
        raise ValueError('MACHINE_ANALYSIS_REDERIVATION_MISMATCH')
    return value
