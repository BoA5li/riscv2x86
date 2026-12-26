"""Static policy for successful data, control and synchronization region events.

Discovery never registers an observer or produces execution evidence. Explicit
experiments can additionally require absence of accesses in scalar regions.
"""
import argparse
import json
import sys

from .l3_intent_requirements import INTENT_SCHEMA, _hash, parse_l3_intent_profile
from functools import partial
from .l3_property_obligations import analyze as analyze_obligations
from .l3_trace_support import emit_json

analyze = partial(analyze_obligations, discovery=True)
POLICY = 'proof-bound-region-events.v1'
CLASSES = {'access_pattern': 'memory_access', 'control_flow': 'control_flow',
           'synchronization': 'synchronization'}


def discover(source, report, translated):
    """Reuse the pinned producer ingress including compiler and archive replay."""
    from .closed_program import approved_findings
    from .l3_implementation_dependencies import implementation_paths
    from .l3_intent_ingress import producer_manifest, produce_intents
    findings = translated['findings']
    if not findings or approved_findings(findings):
        return translated
    if not any(f.get('translationOutcome') in ('emitted', 'strengthened') for f in findings):
        return translated
    command = [sys.executable, '-m', 'riscv2x86_py.l3_discovery']
    for dependency in implementation_paths():
        command.extend(['--dependency', dependency])
    manifest = report.with_name(report.name + '.l3-discovery.json')
    with manifest.open('x') as stream:
        json.dump(producer_manifest(source, command, POLICY), stream, sort_keys=True)
    return produce_intents(source, report, manifest)


def _classify(item):
    from .l2_semantic_profile import profile_from_finding
    f = item['finding']
    artifact = item['translationArtifact']
    ob = analyze(f, item["compilerFunctions"])
    if (ob['fragmentId'] != f['fragment']['id'] or
            ob['proofIdentity'] != artifact['proof_identity'] or
            ob['approvedTargetRelationIdentity'] != artifact['effect_relation_set_identity']):
        raise ValueError('L3_DISCOVERY_PROOF_MISMATCH')
    profile = profile_from_finding(f)
    mem = profile.memory_shape
    if profile.pattern_kind.value == 'unknown':
        raise ValueError('L3_DISCOVERY_PATTERN_UNKNOWN')
    if (profile.pattern_kind.value == 'atomic' and
            (not mem.atomic or not ob.get('synchronizationObligations'))):
        raise ValueError('L3_DISCOVERY_ATOMIC_FACTS_INCONSISTENT')
    # A register-only negative is local to this policy. Never infer it just
    # from a scalar opcode, the absence of a backend or an incomplete shape.
    inactive = (profile.pattern_kind.value == 'scalar' and
                not (mem.reads or mem.writes or mem.atomic) and
                not profile.privileged_shape.present and
                {p['dimension'] for p in ob['requiredProperties']} == {'access_pattern'})
    return ob, [] if inactive else ob['requiredProperties']


def produce(request):
    if (request.get('schemaVersion') != 'riscv2x86.l3-intent-producer-request.v1'
            or request.get('requestIdentity') != _hash({k:v for k,v in request.items()
                                                       if k != 'requestIdentity'})
            or not request.get('candidates')):
        raise ValueError('L3_DISCOVERY_REQUEST_INVALID')
    profiles, decisions, seen = [], [], set()
    for item in request['candidates']:
        f, artifact = item['finding'], item['translationArtifact']
        fid = f['fragment']['id']
        if not fid or fid in seen or f.get('sourceDigest') != request['sourceDigest']:
            raise ValueError('L3_DISCOVERY_BINDING_INVALID')
        seen.add(fid)
        reason = None
        try:
            ob, props = _classify(item)
            sync = ob.get('synchronizationObligations')
            if sync is not None and not sync['basisComplete']:
                reason = 'l3.discovery.sync:' + ','.join(sync['reasonCodes'])
        except (KeyError, TypeError, ValueError, IndexError, AttributeError, OSError) as exc:
            reason = 'l3.discovery.prerequisite:' + (str(exc) or type(exc).__name__)[:300]
            ob, props = None, []
            # A later observer/boundary refusal must not erase source obligations.
            from types import SimpleNamespace
            from .l3_pending import pending_profile
            pending = pending_profile(f, SimpleNamespace(**artifact), allow_relation=True)
            props = pending['requiredProperties']
        classes = sorted({CLASSES[p['dimension']] for p in props})
        kind = ('unknown' if reason else 'none' if not classes else
                classes[0] if len(classes) == 1 else 'composite')
        capabilities = sorted({p['propertyId'] for p in props})
        if ob:
            capabilities.extend(p['propertyId'] for p in
                ob.get('synchronizationObligations', {}).get('requiredSubproperties', []))
            capabilities = sorted(set(capabilities))
        body = dict(schemaVersion=INTENT_SCHEMA, fragmentId=fid,
            programId=ob['programId'] if ob else '', intentKind=kind,
            experimentClasses=classes, sourceIntent=POLICY,
            approvedTargetRelationIdentity='' if kind == 'none' else artifact['effect_relation_set_identity'],
            requiredProperties=props, sourceCapabilities=capabilities, targetCapabilities=capabilities,
            observationBoundary={'kind': POLICY, 'identity': ob['obligationIdentity']} if ob
                else {'kind':'', 'identity':''},
            notClaimedProperties=['execution', 'physical-microarchitecture', 'scalar-access-absence'],
            producer={'kind':'translation-proof','producerIdentity':request['producerIdentity'],
                      'proofIdentity':artifact['proof_identity']}, complete=reason is None)
        profile = parse_l3_intent_profile(dict(body, profileIdentity=_hash(body)))
        profiles.append(profile.to_dict())
        if reason:
            decision = dict(schemaVersion='riscv2x86.l3-intent-disposition.v1', fragmentId=fid,
                profileIdentity=profile.profile_identity, status='prerequisites_missing',
                reasonCodes=[reason])
            decisions.append(dict(decision, dispositionIdentity=_hash(decision)))
    return dict(schemaVersion='riscv2x86.l3-intent-producer-response.v2',
                requestIdentity=request['requestIdentity'], profiles=profiles, dispositions=decisions)


if __name__ == '__main__':
    from .l3_implementation_dependencies import implementation_paths
    parser = argparse.ArgumentParser()
    parser.add_argument('--dependency', action='append', required=True)
    if parser.parse_args().dependency != list(implementation_paths()):
        raise ValueError('L3_DISCOVERY_DEPENDENCIES_UNPINNED')
    emit_json(lambda: produce(json.load(sys.stdin)))
