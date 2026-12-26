"""Family-specific boundary replay; persisted materializability is not authority."""
from .l3_trace_support import identity


def atomic_boundary(finding, functions, sidecar):
    from .l2_atomic_authority import validate_atomic_proof_facts, materialize_atomic_authority
    from .l2_materialization import assess_fragment_l2_materializability
    from .l2_fragment_execution import materialize_fragment_execution_authority
    from .compiler_provenance import bind_compiler_provenance
    approval = finding['approvalArtifact']
    fragment = finding['fragment']
    sequence=approval.get('l2LrscProofFacts') is not None
    if sequence:
        from .l2_lrsc_authority import validate,materialize as sequence_materialize
        validate(finding)
    else:
        validate_atomic_proof_facts(approval.get('l2AtomicProofFacts'), approval, fragment['id'])
    if not isinstance(functions, list):
        raise ValueError('L3_ATOMIC_COMPILER_SNAPSHOT_REQUIRED')
    compiler = fragment['compilerFragmentAuthority']
    matches = [f for f in functions if f.get('functionId') == compiler['functionIdentity']]
    if len(matches) != 1:
        raise ValueError('L3_ATOMIC_COMPILER_FUNCTION_AMBIGUOUS')
    function = matches[0]
    if (function.get('sourceDigest') != compiler['sourceDigest']
            or finding.get('sourceDigest') != compiler['sourceDigest']):
        raise ValueError('L3_ATOMIC_COMPILER_SOURCE_MISMATCH')
    rebuilt = (sequence_materialize if sequence else materialize_atomic_authority)(finding, functions, sidecar.producer.producer_binary_digest)
    if rebuilt is None or rebuilt.to_dict() != sidecar.to_dict():
        raise ValueError('L3_ATOMIC_AUTHORITY_REPLAY_MISMATCH')
    bind_compiler_provenance(fragment, rebuilt)
    decision = assess_fragment_l2_materializability(finding, sidecar=rebuilt)
    if not decision.executable:
        raise ValueError('L3_ATOMIC_MATERIALIZATION_INCOMPLETE:'+','.join(decision.reason_codes))
    # Reproduce even the incomplete generic boundary, for its program/function
    # identity. Its scalar candidate verdict cannot overrule dedicated atomic
    # expression authority; its identities cannot be accepted without replay.
    program_id = str(function.get('programId') or identity({
        'schemaVersion': 'riscv2x86.automatic-program.v1',
        'producerDigest': sidecar.producer.producer_binary_digest}))
    boundaries, _, _ = materialize_fragment_execution_authority([finding], function, program_id)
    boundary = boundaries.get(fragment['id'])
    if boundary is None or boundary.to_dict() != approval.get('l2FragmentOperandBoundary'):
        raise ValueError('L3_ATOMIC_PROGRAM_BOUNDARY_REPLAY_MISMATCH')
    return boundary.to_dict()


def static_boundary(finding, functions, profile, proof):
    """Replay the compiler event scope only, without granting execution.

    A dynamic L2 observation sink is not required to classify a compiler
    region. Never use this path for a rejected sidecar or for synchronization.
    """
    from .approved_replacement import approved_replacement
    from .l2_effect_proof import static_relation_binding
    from .l2_fragment_execution import (fragment_boundary_from_dict, materialize_fragment_execution_authority,
                                        program_execution_authority_from_dict)
    from .l2_static_contract import replay
    a = finding['approvalArtifact']
    frag = finding['fragment']
    fid = frag['id']
    relation = static_relation_binding(a, fid)
    if not relation or profile.profile_identity != a['l2SemanticProfileIdentity']:
        raise ValueError('L3_STATIC_RELATION_REQUIRED')
    compiler = frag['compilerFragmentAuthority']
    matched = [fn for fn in functions if fn.get('functionId') == compiler['functionIdentity']]
    if (len(matched) != 1 or not finding.get('sourceDigest')
            or matched[0].get('sourceDigest') != finding['sourceDigest']
            or compiler['sourceDigest'] != finding['sourceDigest']):
        raise ValueError('L3_STATIC_FUNCTION_MISMATCH')
    fn = matched[0]
    raw = a['l2FragmentOperandBoundary']
    boundary = fragment_boundary_from_dict(raw, expected_fragment_id=fid)
    program = program_execution_authority_from_dict(a['l2ProgramExecutionAuthority'], expected_fragment_id=fid)
    if (boundary.function_id != compiler['functionIdentity']
            or program.function_id != boundary.function_id
            or (fn.get('programId') and fn['programId'] != boundary.program_id)
            or program.program_id != boundary.program_id):
        raise ValueError('L3_STATIC_PROGRAM_MISMATCH')
    rebuilt, _, _ = materialize_fragment_execution_authority([finding], fn, boundary.program_id)
    if fid not in rebuilt or rebuilt[fid].to_dict() != raw:
        raise ValueError('L3_STATIC_BOUNDARY_REPLAY_MISMATCH')
    shell_id = replay(frag, a, finding['sourceDigest'], proof.shell_relation,
                      replacement=approved_replacement(finding))
    from .l3_region_projection import array_projection, frame_projection, validate_projection
    from .l3_pending import source_demands
    from dataclasses import replace
    contract = a['compilerInterfaceContract']
    kind = profile.pattern_kind.value
    projection = None
    if 'privateFrame' in contract:
        projection = frame_projection(contract, profile, proof)
    elif kind in ('memory_load','memory_store') and not profile.memory_shape.object_relative:
        projection = array_projection(frag, fn, contract, kind)
    checked = profile
    if projection is not None:
        validate_projection(projection)
        if (not profile.ordering_shape.complete or not profile.ordering_shape.ordering_known
                or [x['propertyId'] for x in source_demands(profile)] != ['memory.fragment-access']):
            raise ValueError('L3_REGION_UNPROVEN_ORDER_OR_EVENTS')
        # Restricted derived view only. Never alter the archived profile or
        # confer dynamic authority on the static interface.
        checked = replace(profile, profile_identity='', memory_shape=replace(
            profile.memory_shape, object_relative=True, complete=True))
    if profile.pattern_kind.value == 'asm_goto':
        from .l2_asm_goto import validate_asm_goto_proof_facts
        validate_asm_goto_proof_facts(a['l2AsmGotoProofFacts'], frag, a)
    if 'privateFrame' not in contract:
        check_static_effects(checked, proof)
    basis = dict(schemaVersion='riscv2x86.static-region.v1',
        fragmentId=fid, sourceDigest=finding['sourceDigest'], shell=shell_id,
        boundary=raw['boundaryIdentity'], facts=proof.to_dict()['factsIdentity'],
        compiler=compiler['authorityIdentity'], relation=relation)
    if projection is not None:
        basis['logicalProjection'] = projection
    return relation, identity(basis), checked, projection


def check_static_effects(profile, proof):
    from .l3_pending import source_demands
    memory = {'kind','value','subject','memory_coordinates','memory_order'}
    allowed = {
        'scalar': ('ScalarResult', {'kind','value','branch_continuation'}, set()),
        'memory_load': ('ReadMemory', memory, {'memory.fragment-access'}),
        'memory_store': ('WriteMemory', memory, {'memory.fragment-access'}),
        'asm_goto': ('ControlTransfer', {'kind','value','target','branch_condition',
                     'branch_continuation','branch_outcome'}, {'control.fragment-events'})}
    kind = profile.pattern_kind.value
    if kind not in allowed:
        raise ValueError('L3_STATIC_EVENT_DOMAIN_UNSUPPORTED')
    effect, keys, demands = allowed[kind]
    if ({p['propertyId'] for p in source_demands(profile)} != demands
            or len(proof.source_effects) != 1 or len(proof.target_effects) != 1
            or len(proof.relations) != 1
            or proof.source_effects[0].effect_kind != effect
            or proof.target_effects[0].effect_kind != effect
            or not proof.source_effects[0].logical_subject
            or proof.source_effects[0].logical_subject != proof.target_effects[0].logical_subject
            or not keys.issubset(proof.relations[0].preserved_properties)):
        raise ValueError('L3_STATIC_EVENT_PROOF_INCOMPLETE')
    m = profile.memory_shape
    if kind in ('memory_load','memory_store') and (
            not m.object_relative or (m.reads,m.writes) != (kind=='memory_load',kind=='memory_store')):
        raise ValueError('L3_STATIC_OBJECT_COORDINATES_REQUIRED')
