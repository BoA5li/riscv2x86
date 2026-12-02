"""Fresh original receipt checks for bounded program subclaims.

No supplied completeness/approval marker grants a fact. These receipts establish
recorded builds and acquisition of a bounded inventory, never complete ABI,
object legality, execution coverage or semantic refinement.
"""
from . import native_captured_deployment as d
from .verification_session import measured


def build_reference(program):
    from pathlib import Path
    path = Path(program['path'])
    return d.snapshot(path.parent / (path.name + '.project') / 'result.json')


def references(spec_path, builds, inventory=None):
    return {'project': d.snapshot(spec_path),
            'builds': {side: build_reference(builds[side]['program']) for side in ('source', 'target')},
            'machineInventory': inventory}


@measured('program-evidence.checked-subclaims')
def inspect(project_identity, references):
    return inspect_details(project_identity, references)['checkedKinds']


@measured('program-evidence.checked-prerequisites')
def inspect_details(project_identity, references, *, _checked_execution=None):
    from . import native_original_api as api
    from . import native_project_evaluation as project
    if not isinstance(references, dict) or set(references) not in (
            {'project', 'builds', 'machineInventory'},
            {'project', 'builds', 'machineInventory', 'l1Execution'},
            {'project', 'builds', 'machineInventory', 'l1Execution', 'l1FunctionProofs'}):
        raise ValueError('PROGRAM_EVIDENCE_REFERENCES_INVALID')
    if set(references['builds']) != {'source', 'target'}:
        raise ValueError('PROGRAM_EVIDENCE_BOTH_BUILDS_REQUIRED')
    refs = [references['project'], *references['builds'].values()]
    if references['machineInventory'] is not None: refs.append(references['machineInventory'])
    for ref in refs: d.verify_snapshot(ref)
    kinds = ['recorded-project-builds']
    prerequisites = []
    if references['machineInventory'] is not None:
        from .program_machine_inventory import check
        # The original inventory checker already checks the project and both
        # canonical build receipts. Consume that exact dependency graph once,
        # rather than traversing it once here and again inside check(). This
        # is no cache: every public inspect still runs the live checker.
        inventory = check(references['machineInventory']['path'])
        if (inventory['project'] != references['project'] or inventory['builds'] != references['builds']
                or inventory['facts']['projectEvaluationIdentity'] != project_identity):
            raise ValueError('PROGRAM_EVIDENCE_INVENTORY_BINDING_MISMATCH')
        kinds.append('bounded-machine-inventory')
        for row in inventory['facts']['functions']:
            facts = row.get('facts') or {}
            control = facts.get('machineControlPrerequisites')
            if control is None:
                continue
            prerequisites.append({
                'side': row['side'], 'functionAstPath': row['functionAstPath'],
                'instanceBindingIdentities': row['instanceBindingIdentities'],
                'functionSymbol': facts['functionSymbol'],
                'codeDigest': facts.get('analysisCodeDigest', facts['codeDigest']),
                'declaredCodeDigest': facts['codeDigest'],
                'machineRegionEvidence': (facts.get('machineRegionAnalysis') or {}).get('machineRegionEvidence'),
                'normalControlFlowClosed': control['normalControlFlowClosed'],
                'stackPointerRelationChecked': control['stackPointerRelationChecked'],
                'reasonCodes': control['reasonCodes'], 'stackReasonCodes': control['stackReasonCodes'],
                'callSiteCount': len(control['callSites']), 'returnSiteCount': len(control['returnSites']),
                'tailTransferCandidateCount': len(control['tailTransferCandidates']),
                'terminalCallSiteCount': len(control['terminalCallSites']),
                'normalFrameContract': facts['derivedCallContracts']['rootContract'],
                'conditionalFrameContract': next((r.get('conditionalFrameContract') for r in
                    facts['derivedCallContracts']['functions']
                    if r['functionSubject'] == facts['functionSubject']), None),
                'analyzedCalleeFunctionCount': facts['derivedCallContracts']['analyzedFunctionCount'],
                'consumedNormalFrameCallCount': sum(c['calleeNormalFrameTransferVerified'] for c in control['callSites']),
                'externalTransferIdentities': [
                    {k: target[k] for k in ('entryAddress', 'disposition', 'staticTargetIdentityChecked',
                                            'runtimeBindingVerified', 'calleeEffectsVerified')}
                    for target in facts['externalTransferIdentities']],
                'scope': control['scope'], 'machineAbiClosureVerified': False,
                'canonicalInstructionCoverageVerified': False})
    else:
        spec = project.check(references['project']['path'])
        if spec['projectEvaluationIdentity'] != project_identity:
            raise ValueError('PROGRAM_EVIDENCE_PROJECT_MISMATCH')
        builds = api.current_builds(spec, {'builds': references['builds']})
        for side, build in builds.items():
            if build_reference(build['program']) != references['builds'][side]:
                raise ValueError('PROGRAM_EVIDENCE_BUILD_LOCATION_MISMATCH')
    result = {'checkedKinds': kinds, 'machinePrerequisites': prerequisites}
    if 'l1Execution' in references:
        from .program_l1_execution import check as check_execution
        ref = references['l1Execution']; d.verify_snapshot(ref)
        if _checked_execution is None:
            execution = check_execution(ref['path'])
        else:
            # Private same-call handoff from original readback, never a JSON
            # approval flag. Match the exact retained receipt and check its
            # live logs again without retraversing the project/AST/build DAG.
            execution = _checked_execution
            if execution != d.read(ref['path']):
                raise ValueError('PROGRAM_EVIDENCE_EXECUTION_HANDOFF_MISMATCH')
            d.verify_snapshots(execution['executionArtifacts'])
        if execution['project'] != references['project'] or execution['builds'] != references['builds']:
            raise ValueError('PROGRAM_EVIDENCE_L1_EXECUTION_BINDING_MISMATCH')
        result.update(checkedObservation=execution['observation'],
                      finiteL1=execution['finiteComparison'])
        refs.append(ref)
    if 'l1FunctionProofs' in references:
        from .native_l1_function_proofs import _check as check_functions
        ref = references['l1FunctionProofs']; d.verify_snapshot(ref)
        functions = check_functions(ref['path'], _inventory=inventory if references['machineInventory'] is not None else None)
        if (functions['project'] != references['project']
                or functions['builds'] != references['builds']
                or functions['machineInventory'] != references['machineInventory']):
            raise ValueError('PROGRAM_EVIDENCE_L1_FUNCTION_BINDING_MISMATCH')
        result['functionRefinement'] = functions
        refs.append(ref)
    for ref in refs: d.verify_snapshot(ref)
    if _checked_execution is not None:
        d.verify_snapshots(_checked_execution['executionArtifacts'])
    return result

# A standalone prerequisite check is also a read-only source boundary.
from .verification_boundary import readonly_check as _readonly_check
inspect_details = _readonly_check(inspect_details)
