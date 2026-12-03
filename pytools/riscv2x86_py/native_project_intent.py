"""Preserve seed-declared intent in ORIGINAL project evaluation requests.

No intent inference from instructions, library names or observed outputs.
The existing L3 classifier, capability resolver and evidence checkers remain
the only authorities. A declared intent is never silently reduced to L0-L2.
"""
from copy import deepcopy
from pathlib import Path

from . import native_captured_deployment as d
from .l3_intent_requirements import classify_l3_requirements
from .l3_provider_resolution import REGISTRY_SCHEMA
from .l3_scoped_policy import POLICY, select
from .validation_runtime_registry import (
    validation_runtime_registry_from_dict, VALIDATION_RUNTIME_REGISTRY_SCHEMA)


def contracts(report, environment_id, registry_path=None, *, scoped=False):
    manifest = classify_l3_requirements(report).to_dict()
    rows = manifest['requirements']
    missing = [r['findingId'] for r in rows if r['intentKind'] == 'unknown']
    declared = any(f.get('l3IntentProfile') is not None for f in report.get('findings', []))
    # Explicit NONE is different from missing intent. Unknown/incomplete
    # declared profiles still require the original L3 refusal, never a pass.
    requested = (registry_path is not None or
                 (declared and any(r['intentKind'] != 'none' for r in rows)))
    decisions = [select(row) for row in rows] if scoped else []
    if scoped:
        requested = any(row['status'] in {'required', 'needs_route'}
                        or (row['status'] == 'inconclusive'
                            and (finding.get('l3IntentProfile') is not None or registry_path is not None))
                        for row, finding in zip(decisions, report['findings']))
    descriptor = None; ref = None
    if registry_path is not None:
        if not Path(registry_path).is_absolute():
            raise ValueError('PROJECT_L3_ABSOLUTE_REGISTRY_REQUIRED')
        ref = d.snapshot(registry_path); descriptor = d.read(ref['path'])
        if (not isinstance(descriptor, dict) or set(descriptor) != {'type', 'config'}
                or descriptor['type'] != 'l3-capability-provider-registry'
                or not isinstance(descriptor['config'], dict)
                or descriptor['config'].get('environmentId') != environment_id):
            raise ValueError('PROJECT_L3_REGISTRY_ENVIRONMENT_OR_OWNER_MISMATCH')
        validation_runtime_registry_from_dict({
            'schemaVersion': VALIDATION_RUNTIME_REGISTRY_SCHEMA,
            'version': 'original-project.v1', 'validators': {'L3': descriptor}})
        d.verify_snapshot(ref)
    elif requested:
        # Resolve to an explicit unavailable provider when the ORIGINAL L3
        # layer is reached. Inventing runner capabilities would be unsound.
        descriptor = {'type': 'l3-capability-provider-registry', 'config': {
            'schemaVersion': REGISTRY_SCHEMA, 'providers': [],
            'executionProfile': 'rv64gc-user-to-x86_64-user',
            'sourceCapabilities': [], 'targetCapabilities': [],
            'environmentId': environment_id}}
    if scoped and descriptor is not None:
        descriptor = deepcopy(descriptor)
        descriptor['config']['scopePolicy'] = POLICY
    body = {'schemaVersion': 'riscv2x86.project-intent-routing.v1',
            'reportIdentity': d.identity(report), 'requirementManifestIdentity': manifest['manifestIdentity'],
            'policy': 'seed-declared-intent-only', 'L3Requested': requested,
            'missingIntentFindingIds': missing,
            'status': ('declared-intent-L3-required' if requested else
                       'intent-missing' if missing else 'explicit-no-L3-intent'),
            'registry': ref, 'semanticApproval': False,
            'scope': 'intent-routing-not-intent-proof-or-program-acceptance'}
    if scoped:
        body['policy'] = POLICY
        body['fragmentDecisions'] = decisions
        if not requested and any(row['status'] == 'outside_scope' for row in decisions):
            body['status'] = 'no-in-scope-L3-property' if not missing else 'intent-missing'
    return manifest, d.seal(body, 'intentRoutingIdentity'), deepcopy(descriptor)
