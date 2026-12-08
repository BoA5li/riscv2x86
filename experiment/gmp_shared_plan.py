"""Re-derive an existing shared-library route from GMP qualification receipts."""
from pathlib import Path

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.native_dependency_inventory import checked_records
from riscv2x86_py.native_project_evaluation import unique
from riscv2x86_py.project_native_input import execution_environment

SCHEMA = 'riscv2x86.gmp-qualified-shared-plan.v1'
CAMPAIGN = 'riscv2x86.gmp-campaign-qualification.v1'
READY = 'ready_for_original_translation_trial'


def derive(qualification_path, context_id):
    qualification_ref = d.snapshot(qualification_path)
    qualification = d.read(qualification_ref['path'])
    d.checked(qualification, 'qualificationIdentity')
    if qualification['schemaVersion'] != CAMPAIGN:
        raise ValueError('GMP_SHARED_QUALIFICATION_SCHEMA_MISMATCH')
    row = unique([row for row in qualification['contexts'] if row['contextIdentity'] == context_id
                  and row['status'] == READY], 'GMP_SHARED_QUALIFIED_CONTEXT_REQUIRED')
    routes = {d.identity(route): route for route in row['pairedRouteCandidates']}
    route = unique(list(routes.values()), 'GMP_SHARED_ROUTE_NOT_UNIQUE')
    d.verify_snapshot(row['bindingBundle'])
    refs = qualification['captureReferences']['target']
    wanted = {route[key] for key in ('targetLibraryActionIdentity', 'targetEntryActionIdentity',
                                    'targetObjectProducerActionIdentity')}
    actions = {}
    for ref in refs:
        d.verify_snapshot(ref)
        raw = d.read(ref['path'])
        present = [a for a in raw['actions'] if a['actionIdentity'] in wanted]
        if not present:
            continue
        for action in checked_records(ref['path'])['actions']:
            key = action['actionIdentity']
            if key in wanted:
                actions.setdefault(key, {})[ref['path']] = (action, ref)
        d.verify_snapshot(ref)
    selected = {
        key: unique(list(actions.get(key, {}).values()), 'GMP_SHARED_TARGET_ACTION_NOT_UNIQUE')
        for key in wanted
    }
    library_action, library_ref = selected[route['targetLibraryActionIdentity']]
    entry_action, entry_ref = selected[route['targetEntryActionIdentity']]
    producer, producer_ref = selected[route['targetObjectProducerActionIdentity']]
    if producer_ref != library_ref:
        raise ValueError('GMP_SHARED_TARGET_PRODUCER_CAPTURE_DIFFERS')
    library, entry = d.captured_link(library_action), d.captured_link(entry_action)
    obj = unique([i for i in library['inputs'] if i['argumentIndex'] == route['targetObjectArgumentIndex']],
                 'GMP_SHARED_TARGET_OBJECT_POSITION_NOT_UNIQUE')
    produced = producer['observedOutput']
    if (producer['kind'] != 'compile' or producer.get('exitStatusObserved') is not True
            or producer.get('observedReturnCode') != 0
            or any(obj[k] != produced[k] for k in ('resolvedPath', 'digest'))):
        raise ValueError('GMP_SHARED_TARGET_COMPILE_BINDING_MISMATCH')
    original_library = library['originalOutput']
    positions = [i['argumentIndex'] for i in entry['inputs']
                 if all(i[k] == original_library[k] for k in ('resolvedPath', 'digest'))]
    lib_elf = d.parse(Path(original_library['path']).read_bytes(), readonly=True)
    entry_elf = d.parse(Path(entry['originalOutput']['path']).read_bytes(), readonly=True)
    if (not positions or lib_elf['machine'] != 62 or lib_elf['elfType'] != 3 or not lib_elf['soname']
            or entry_elf['machine'] != 62 or entry_elf['elfType'] not in (2, 3)
            or not entry_elf['interpreter']):
        raise ValueError('GMP_SHARED_TARGET_LIBRARY_OR_ENTRY_MISMATCH')
    provenance = entry_action['provenance']
    capture = Path(provenance['configPath']).parent / 'invocations' / (provenance['invocationId'] + '.start.json')
    capture_ref = d.snapshot(capture)
    env = execution_environment(d.read(capture))
    env['LC_ALL'] = 'C'
    d.verify_snapshots([qualification_ref, library_ref, entry_ref, capture_ref])
    return d.seal({
        'schemaVersion': SCHEMA, 'qualification': qualification_ref, 'contextIdentity': context_id,
        'bundle': row['bindingBundle'], 'sourceEntryActionIdentity': route['sourceEntryActionIdentity'],
        'libraryRecords': library_ref, 'testRecords': entry_ref, 'entryInvocation': capture_ref,
        'library': library, 'entry': entry, 'entryLibraryPositions': positions,
        'originalObject': obj, 'originalObjectProducer': producer, 'soname': lib_elf['soname'],
        'environment': env, 'semanticApproval': False,
    }, 'deploymentPlanIdentity')


def validate(plan, bundle, source_entry):
    if (plan['bundle'] != bundle or plan['sourceEntryActionIdentity'] != source_entry
            or derive(plan['qualification']['path'], plan['contextIdentity']) != plan):
        raise ValueError('GMP_SHARED_QUALIFIED_PLAN_REDERIVATION_MISMATCH')
