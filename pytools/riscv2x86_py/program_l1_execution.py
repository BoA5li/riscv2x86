"""Checked finite L1 executions; never a universal program-equivalence proof.

The original project observer/comparator owns execution and comparison. This
module binds its logs, commands, build receipts and complete declared case set
to a rederivable certificate. It introduces no translation or execution route.
"""
from pathlib import Path

from . import native_captured_deployment as d
from .native_verifier_manifest import current, compare
from .native_external_providers import checked

SCHEMA = 'riscv2x86.checked-project-L1-execution.v1'
OBSERVATION_SCHEMA = 'riscv2x86.project-process-observation.v2'


def assess(spec, observation):
    """Prove only the retained finite comparisons, with case-level validity."""
    planned = len(spec.get('cases', []))
    indices = observation.get('caseIndices', [])
    rows = observation.get('cases', [])
    if (observation.get('schemaVersion') != OBSERVATION_SCHEMA
            or not isinstance(indices, list) or not indices
            or any(type(i) is not int or not 0 <= i < planned for i in indices)
            or indices != sorted(set(indices)) or len(rows) != len(indices)):
        raise ValueError('L1_EXECUTION_CASE_ACCOUNTING_INVALID')
    loaders_ok = not observation['loaderListFailed']
    valid = []; unavailable = []; counterexamples = []
    for index, row in zip(indices, rows):
        if row.get('caseIndex') != index or row.get('case') != spec['cases'][index]:
            raise ValueError('L1_EXECUTION_CASE_BINDING_MISMATCH')
        usable = loaders_ok
        for side in ('source', 'target'):
            failure = row[side + 'FailureReason']
            code = row[side + 'ReturnCode']
            if failure not in (None, 'TIMEOUT', 'LOG_BUDGET_EXCEEDED') or type(code) is not int:
                raise ValueError('L1_EXECUTION_CASE_RECORD_INVALID')
            usable &= failure is None
        # A valid reference followed by a target crash/invalid exit is a real
        # difference, not an input-domain failure that hides a counterexample.
        usable &= row['sourceReturnCode'] in row['case']['expectedExitCodes']
        if usable:
            valid.append(index)
            mismatches=list(row['mismatches'])
            if row['sourceReturnCode']!=row['targetReturnCode'] and not mismatches:
                mismatches.append('exit-code')
            if mismatches:
                counterexamples.append({'caseIndex': index, 'mismatches': mismatches})
        else:
            unavailable.append(index)
    missing = sorted(set(range(planned)) - set(indices))
    complete = bool(planned) and not missing and not unavailable
    status = 'failed' if counterexamples else 'verified' if complete else 'inconclusive'
    reasons = []
    if counterexamples: reasons.append('L1_PROCESS_OBSERVATION_MISMATCH')
    if missing: reasons.append('L1_DECLARED_CASE_COVERAGE_REQUIRED')
    if unavailable: reasons.append('L1_CASE_EXECUTION_UNAVAILABLE_OR_OUTSIDE_DOMAIN')
    return {
        'schemaVersion': 'riscv2x86.finite-L1-comparison.v1',
        'status': status,
        'claimScope': 'declared-finite-cases-exact-process-output-and-exit',
        'projectEvaluationIdentity': spec['projectEvaluationIdentity'],
        'plannedCaseCount': planned, 'selectedCaseIndices': indices,
        'validComparisonCaseIndices': valid, 'unavailableCaseIndices': unavailable,
        'missingCaseIndices': missing, 'counterexamples': counterexamples,
        'allDeclaredCasesCompared': complete, 'reasonCodes': reasons,
        'observationIdentity': d.identity(observation),
        'inputRelationScope': 'recorded-command-arguments-and-environment-not-internal-object-domain',
        'naturalRunImageIdentityVerified': False,
        'programEquivalenceProved': False,
        'semanticApproval': False,
    }


def _derive(spec_path, build_refs, directory):
    from . import native_project_evaluation as project
    from .native_original_api import current_builds
    from .translation_validation import ProgramArtifact
    spec = project.check(spec_path)
    builds = current_builds(spec, {'builds': build_refs})
    programs = {side: ProgramArtifact(side, row['program']['path'], 'executable',
                                      row['program']['digest'])
                for side, row in builds.items()}
    # Formal L1 receipts always cover every case. Partial diagnostics cannot
    # be relabeled as a full declared-suite execution.
    _, recipe = project.observation_recipe(spec, programs['source'], programs['target'])
    root = Path(directory).resolve(strict=True)
    refs = []
    for item in recipe:
        for name in ('execution.json', 'stdout.log', 'stderr.log'):
            refs.append(d.snapshot(root / item['path'] / name))
    for ref in refs: d.verify_snapshot(ref)
    observation = project.rederive_observations(spec, programs['source'], programs['target'], root)
    result = {'project': d.snapshot(spec_path), 'builds': build_refs,
              'directory': str(root), 'executionArtifacts': refs,
              'observation': observation, 'finiteComparison': assess(spec, observation)}
    for ref in refs: d.verify_snapshot(ref)
    return result


def acquire(spec_path, build_refs, directory):
    from .native_project_evaluation import write
    root = Path(directory).resolve(strict=True)
    value = d.seal({'schemaVersion': SCHEMA, 'verifier': current(),
                    **_derive(spec_path, build_refs, root)}, 'l1ExecutionIdentity')
    path = root / 'l1-execution.json'
    if path.exists() or path.is_symlink(): raise FileExistsError(str(path))
    write(path, value)
    check(path)
    return d.snapshot(path)


def check(path):
    value = d.read(path); checked(value, 'l1ExecutionIdentity')
    compare(value['verifier'], current())
    if value['schemaVersion'] != SCHEMA:
        raise ValueError('L1_EXECUTION_SCHEMA_INVALID')
    root = Path(path).resolve(strict=True).parent
    if Path(path).name != 'l1-execution.json' or value['directory'] != str(root):
        raise ValueError('L1_EXECUTION_LOCATION_MISMATCH')
    for ref in value['executionArtifacts']: d.verify_snapshot(ref)
    expected = d.seal({'schemaVersion': SCHEMA, 'verifier': current(),
                       **_derive(value['project']['path'], value['builds'], root)},
                      'l1ExecutionIdentity')
    if value != expected:
        raise ValueError('L1_EXECUTION_REDERIVATION_MISMATCH')
    return value

# Public readback owns a fresh, bounded verifier-source check.
from .verification_boundary import readonly_check as _readonly_check
check = _readonly_check(check)
