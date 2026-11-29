"""Turn checked registered entries into executable ORIGINAL corpus tasks.

No domain is copied between functions/configurations. Every task comes from its
own checked preflight contract; excluded tasks and entries lacking contracts
remain in the accounting. This never searches source text or forces branches.
"""
from pathlib import Path

from . import native_project_inventory as inventory
from . import native_api_campaign as campaign
from . import native_api_corpus as corpus
from . import native_captured_deployment as d
from .native_external_providers import checked
from .project_acquisition import publish_checked

SCHEMA = 'riscv2x86.inventory-task-selection.v1'


def derive(inventory_path):
    reference = d.snapshot(inventory_path); value = inventory.check(inventory_path)
    tasks = []; selections = []; seen = {}
    for context in value['contexts']:
        preflight = campaign.check_preflight(context['preflight']['path'])
        plan = campaign.check_plan(preflight['plan']['path'])
        selector = {'configuration': plan['configuration']['path'],
                    'domain': plan['domain']['path'], 'functionAstPath': plan['functionAstPath'],
                    'assumptionSources': [r['path'] for r in plan['assumptionSources']]}
        # Same content selectors cannot inflate the task denominator, even if
        # registered through different path aliases or different task labels.
        key = d.identity({'configuration': plan['configuration']['digest'],
                          'domain': plan['domain']['digest'],
                          'functionAstPath': plan['functionAstPath'],
                          'assumptionSources': [r['digest'] for r in plan['assumptionSources']]})
        if key not in seen:
            seen[key] = 'entry-' + key[7:]
            tasks.append({'taskId': seen[key], **selector})
        for finding in context['findings']:
            available = finding['entryContractAvailable']
            selections.append({'project': context['project'],
                'findingIndex': finding['findingIndex'], 'fragmentId': finding['fragmentId'],
                'instanceBindingIdentity': finding['instanceBindingIdentity'],
                'taskId': seen[key] if available else None,
                'sourceConditionExcluded': finding['sourceConditionExcluded'],
                'reasonCode': '' if available else 'CHECKED_ENTRY_DOMAIN_REQUIRED'})
        for instance in context['unrepresentedEditedInstances']:
            selections.append({'project': context['project'], 'findingIndex': None,
                'fragmentId': None, 'instanceBindingIdentity': instance,
                'taskId': None, 'sourceConditionExcluded': None,
                'reasonCode': 'EDITED_INSTANCE_REPORT_BINDING_REQUIRED'})
    d.verify_snapshot(reference)
    manifest = {'schemaVersion': corpus.INPUT, 'tasks': tasks}
    body = {'schemaVersion': SCHEMA, 'inventory': reference,
            'taskManifestIdentity': d.identity(manifest), 'selections': selections,
            'plannedTaskCount': len(tasks),
            'unconfiguredFindingCount': sum(r['taskId'] is None for r in selections),
            'runtimeAcquisitionPerformed': False, 'canonicalInstructionCoverageVerified': False,
            'semanticApproval': False,
            'scope': 'registered-checked-entry-contracts-not-entire-corpus-or-execution-proof'}
    return manifest, d.seal(body, 'taskSelectionIdentity')


def check(path):
    path = Path(path).resolve(); value = d.read(path); checked(value, 'taskSelectionIdentity')
    d.verify_snapshot(value['inventory'])
    manifest, expected = derive(value['inventory']['path'])
    if value != expected or d.read(path.parent / 'tasks.json') != manifest:
        raise ValueError('INVENTORY_TASK_SELECTION_REDERIVATION_MISMATCH')
    # Run the ORIGINAL task parser as well. In particular, no unchecked task
    # list or convenient function-name join becomes an execution contract.
    corpus.make_plan(path.parent / 'tasks.json', evaluate=True)
    return value


def acquire(inventory_path, output):
    manifest, value = derive(inventory_path)
    root = Path(output).resolve(); root.mkdir(parents=True, exist_ok=False)
    from .native_project_evaluation import write
    write(root / 'tasks.json', manifest)
    publish_checked(root / 'selection.json', value, check)
    return value
