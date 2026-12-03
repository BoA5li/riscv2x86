"""Batch captured project contexts through the ORIGINAL diagnostic/formal routes.

No API domain is required to discover/translate/build a project. Optional API
tasks keep their own checked domains and providers. This module schedules and
accounts evidence; it implements no translator, validator or approval rule.
"""
from collections import Counter
from pathlib import Path

from . import native_captured_deployment as d
from . import native_project_campaign as campaign
from . import native_project_diagnostic as diagnostic
from . import native_api_corpus as api_corpus
from .native_external_providers import checked
from .native_original_corpus import lock
from .project_acquisition import publish, publish_checked, read_published as _read_published
from .verification_boundary import readonly_check as _readonly_check

INPUT = 'riscv2x86.project-corpus-input.v1'
PLAN = 'riscv2x86.project-corpus-plan.v1'
CONTEXT = 'riscv2x86.project-corpus-context.v1'
PROGRESS = 'riscv2x86.project-corpus-progress.v1'


def base_configuration(path):
    mode, plan, reference = campaign.replan_configuration(path)
    return (plan['basePlan'] if mode == 'diagnostic' else plan), reference


def make_plan(path):
    reference = d.snapshot(path); raw = d.read(path)
    required = {'schemaVersion', 'corpusId', 'contexts'}
    if (not isinstance(raw, dict) or not required <= set(raw) <= required | {'apiManifest', 'discoveryIndex'}
            or raw.get('schemaVersion') != INPUT or not isinstance(raw.get('corpusId'), str)
            or not raw['corpusId'] or not isinstance(raw['contexts'], list) or not raw['contexts']):
        raise ValueError('PROJECT_CORPUS_INPUT_INVALID')
    rows = []; names = set(); identities = set()
    for row in raw['contexts']:
        if (not isinstance(row, dict) or set(row) != {'contextId', 'configuration'}
                or not isinstance(row['contextId'], str) or not row['contextId']
                or row['contextId'] in names or not isinstance(row['configuration'], str)
                or not Path(row['configuration']).is_absolute()):
            raise ValueError('PROJECT_CORPUS_CONTEXT_INVALID')
        plan, ref = base_configuration(row['configuration'])
        key = plan['campaignPlanIdentity']
        if key in identities:
            raise ValueError('PROJECT_CORPUS_DUPLICATE_CONFIGURATION')
        names.add(row['contextId']); identities.add(key)
        rows.append({'contextId': row['contextId'], 'configuration': ref, 'campaignPlan': plan})
    api = None
    if 'apiManifest' in raw:
        if not isinstance(raw['apiManifest'], str) or not Path(raw['apiManifest']).is_absolute():
            raise ValueError('PROJECT_CORPUS_API_MANIFEST_PATH_REQUIRED')
        api = api_corpus.make_plan(raw['apiManifest'], evaluate=True)
        for task in api['tasks']:
            base, _ = base_configuration(task['campaignPlan']['configuration']['path'])
            if base['campaignPlanIdentity'] not in identities:
                raise ValueError('PROJECT_CORPUS_API_CONTEXT_NOT_REGISTERED')
    discovery = raw.get('discoveryIndex')
    if discovery is not None: d.verify_snapshot(discovery)
    d.verify_snapshot(reference)
    return d.seal({'schemaVersion': PLAN, 'input': reference, 'corpusId': raw['corpusId'],
                   'contexts': rows, 'apiPlan': api, 'discoveryIndex': discovery,
                   'scope': 'explicit-captured-context-roster-not-upstream-corpus-completeness'},
                  'projectCorpusPlanIdentity')


def check_plan(path):
    value = d.read(path); checked(value, 'projectCorpusPlanIdentity')
    if value != make_plan(value['input']['path']):
        raise ValueError('PROJECT_CORPUS_PLAN_CHANGED')
    return value


def configurations_from_index(path):
    """Use old artifacts as configuration selectors only, never old proof authority."""
    raw = d.read(path)
    if not isinstance(raw, list): raise ValueError('PROJECT_CORPUS_REVIEW_INDEX_INVALID')
    selected = []; seen = set()
    schemas = {'riscv2x86.original-api-preflight.v1', 'riscv2x86.original-api-campaign-result.v1',
               'riscv2x86.original-api-campaign-plan.v1', api_corpus.INPUT,
               campaign.PLAN, diagnostic.PLAN}
    for row in raw:
        if row.get('schemaVersion') not in schemas: continue
        ref = {k: row[k] for k in ('path', 'resolvedPath', 'digest')}
        d.verify_snapshot(ref); value = d.read(ref['path']); schema = value.get('schemaVersion')
        if schema != row['schemaVersion']: raise ValueError('PROJECT_CORPUS_INDEX_SCHEMA_MISMATCH')
        if schema in (campaign.PLAN, diagnostic.PLAN):
            configurations = [ref['path']]
        elif schema == api_corpus.INPUT:
            configurations = [t['configuration'] for t in value['tasks']]
        else:
            if schema != 'riscv2x86.original-api-campaign-plan.v1':
                d.verify_snapshot(value['plan']); value = d.read(value['plan']['path'])
            checked(value, 'apiCampaignPlanIdentity')
            d.verify_snapshot(value['configuration'])
            configurations = [value['configuration']['path']]
        for configuration in configurations:
            base, original = base_configuration(configuration)
            identity = base['campaignPlanIdentity']
            if identity not in seen:
                seen.add(identity); selected.append(original['path'])
        d.verify_snapshot(ref)
    if not selected: raise ValueError('PROJECT_CORPUS_NO_CAPTURED_CONFIGURATIONS_IN_INDEX')
    return selected


def create_manifest(configurations, output, *, corpus_id, api_manifest=None, review_index=None):
    rows = []; seen = set()
    for path in configurations:
        base, ref = base_configuration(path); key = base['campaignPlanIdentity']
        if key in seen:
            raise ValueError('PROJECT_CORPUS_DUPLICATE_CONFIGURATION')
        seen.add(key)
        rows.append({'contextId': 'context-' + key[7:], 'configuration': ref['path']})
    body = {'schemaVersion': INPUT, 'corpusId': corpus_id, 'contexts': rows}
    if review_index is not None: body['discoveryIndex'] = d.snapshot(review_index)
    if api_manifest is not None: body['apiManifest'] = str(Path(api_manifest).resolve(strict=True))
    path = Path(output).absolute()
    if path.exists() or path.is_symlink(): raise ValueError('PROJECT_CORPUS_MANIFEST_EXISTS')
    from .native_project_evaluation import write
    write(path, body)
    make_plan(path)
    return body


def _child(ref, expected, checker):
    if ref is None: return None
    if ref['path'] != str(expected) or expected.is_symlink():
        raise ValueError('PROJECT_CORPUS_CHILD_LOCATION_CHANGED')
    d.verify_snapshot(ref)
    value = checker(expected)
    d.verify_snapshot(ref)
    return value


def _decode_detail(layer):
    import json
    detail = layer.get('detail') or {}
    if isinstance(detail, str):
        try: detail = json.loads(detail)
        except ValueError: return {}
    return detail if isinstance(detail, dict) else {}


def partial_translation(root, base):
    """Retain a checked failed translation report without granting audit authority."""
    path = root / 'diagnostic/preparation/progress.json'
    if not path.is_file(): return None
    prefix = campaign.check_progress(path)
    if d.read(prefix['plan']['path']) != base:
        raise ValueError('PROJECT_CORPUS_PARTIAL_PLAN_MISMATCH')
    for attempt in reversed(prefix['attempts']):
        if attempt['stage'] != 'original' or attempt['status'] != 'failed': continue
        candidate = Path(attempt['directory']) / 'work/translation/result.json'
        if not candidate.is_file(): continue
        value = campaign.route.check_translation(candidate)
        prepared = campaign.route.check_input(value['input']['path'])
        if prepared['bundle'] != base['bundle']:
            raise ValueError('PROJECT_CORPUS_PARTIAL_BUNDLE_MISMATCH')
        return d.snapshot(candidate), value
    return None


def report_findings(reference):
    d.verify_snapshot(reference); report = d.read(reference['path'])
    if not isinstance(report.get('findings'), list):
        raise ValueError('PROJECT_CORPUS_REPORT_FINDINGS_REQUIRED')
    rows = []
    for number, finding in enumerate(report['findings']):
        binding = finding.get('physicalEditBinding') or {}
        rows.append({'findingIndex': number, 'fragmentId': (finding.get('fragment') or {}).get('id'),
            'instanceBindingIdentity': binding.get('instanceBindingIdentity'),
            'translationOutcome': finding.get('translationOutcome'),
            'canonicalInstructionCoverageVerified': False})
    return rows


@_readonly_check
def context_view(root, plan, index, diagnostic_ref, formal_ref):
    row = plan['contexts'][index]
    diagnostic_check = _child(diagnostic_ref, root / 'diagnostic/progress.json',
                              diagnostic._checked_progress)
    diag = diagnostic_check[0] if diagnostic_check is not None else None
    formal = None
    if formal_ref is not None:
        # The diagnostic checker already verified its preparation campaign,
        # including any formal continuation, inside this same byte boundary.
        if diagnostic_check is None or diagnostic_check[1].prefix is None:
            raise ValueError('PROJECT_CORPUS_FORMAL_PREFIX_REQUIRED')
        formal = _child(formal_ref, root / 'diagnostic/preparation/progress.json',
                        lambda _: diagnostic_check[1].prefix)
    view = {'contextId': row['contextId'], 'discoveryStatus': 'not_completed',
            'findings': [], 'projectCaseCount': len(row['campaignPlan']['cases']),
            'diagnostic': None, 'formal': None}
    if diag is None:
        if formal is not None: raise ValueError('PROJECT_CORPUS_FORMAL_PREFIX_REQUIRED')
        return view
    diag_plan = d.read(diag['plan']['path'])
    expected = diagnostic.make_plan(row['campaignPlan'], list(range(len(row['campaignPlan']['cases']))),
                                    machine_inventory=diag_plan.get('machineInventory',True))
    if diag_plan != expected: raise ValueError('PROJECT_CORPUS_DIAGNOSTIC_PLAN_MISMATCH')
    facts = diagnostic.facts(diag)
    view['diagnostic'] = {k: facts[k] for k in (
        'status', 'completedStages', 'blockedStages', 'currentAcquisitionFailures',
        'plannedCaseCount', 'selectedCaseIndices', 'observedCaseCount', 'observations')}
    if 'preparation' not in diag['checkpoints']:
        if formal is not None: raise ValueError('PROJECT_CORPUS_FORMAL_PREFIX_REQUIRED')
        partial = partial_translation(root, row['campaignPlan'])
        if partial is not None:
            reference, translation = partial
            view.update(discoveryStatus='checked-original-attempt-report',
                partialTranslation=reference, report=translation['report'],
                translationStatus=('candidate-audit-incomplete' if campaign.route.translation_complete(translation)
                                   else 'incomplete'),
                findings=report_findings(translation['report']))
        return view
    node = d.read(diag['checkpoints']['preparation']['path'])
    prefix = node['facts']['prefixCheckpoints']
    d.verify_snapshot(prefix['original'])
    run = d.read(prefix['original']['path'])
    translation_ref = run['translation']; d.verify_snapshot(translation_ref)
    translation = d.read(translation_ref['path'])
    report_ref = translation['report']; d.verify_snapshot(report_ref)
    view['discoveryStatus'] = 'checked-original-report'
    view['report'] = report_ref
    view['findings'] = report_findings(report_ref)
    d.verify_snapshot(prefix['applicability'])
    view['applicability'] = d.read(prefix['applicability']['path'])['facts']
    if formal is not None:
        if d.read(formal['plan']['path']) != row['campaignPlan']:
            raise ValueError('PROJECT_CORPUS_FORMAL_PLAN_MISMATCH')
        if any(formal['checkpoints'].get(k) != ref for k, ref in prefix.items()):
            raise ValueError('PROJECT_CORPUS_FORMAL_PREFIX_MISMATCH')
        view['formal'] = campaign.facts(formal)
        if 'evaluation' in formal['checkpoints']:
            reference = formal['checkpoints']['evaluation']
            d.verify_snapshot(reference)
            value = d.read(reference['path'])
            view['formal']['scopedL2Acquisition'] = value.get('scopedL2Acquisition')
            view['formal']['readiness'] = value.get('readiness')
            view['formal']['independentProgramAuditPerformed'] = value.get('independentProgramAuditPerformed')
    return view


def check_context(path, plan, index):
    path = Path(path).resolve(strict=True); value = d.read(path)
    checked(value, 'contextResultIdentity')
    required = {'schemaVersion', 'plan', 'contextIndex', 'diagnostic', 'formal',
                'failures', 'view', 'contextResultIdentity'}
    if (set(value) != required or value['schemaVersion'] != CONTEXT
            or value['contextIndex'] != index):
        raise ValueError('PROJECT_CORPUS_CONTEXT_RESULT_INVALID')
    d.verify_snapshot(value['plan'])
    if d.read(value['plan']['path']) != plan:
        raise ValueError('PROJECT_CORPUS_CONTEXT_PLAN_MISMATCH')
    stages = set()
    for failure in value['failures']:
        if (set(failure) != {'stage', 'errorType', 'detail'}
                or failure['stage'] not in ('diagnostic', 'formal')
                or failure['stage'] in stages
                or not all(isinstance(v, str) for v in failure.values())):
            raise ValueError('PROJECT_CORPUS_FAILURE_INVALID')
        stages.add(failure['stage'])
    expected = context_view(path.parent, plan, index, value['diagnostic'], value['formal'])
    if value['view'] != expected:
        raise ValueError('PROJECT_CORPUS_CONTEXT_REDERIVATION_MISMATCH')
    return value


def acquire_context(root, plan_path, plan, index):
    root.mkdir()
    refs = {'diagnostic': None, 'formal': None}; failures = []
    base = plan['contexts'][index]['campaignPlan']
    diag_plan = diagnostic.make_plan(base, list(range(len(base['cases']))),machine_inventory=False)
    diagnostic_root = root / 'diagnostic'
    diagnostic_path = diagnostic_root / 'progress.json'
    produced = None
    try:
        produced = diagnostic.execute(diag_plan, diagnostic_root)
    except Exception as exc:
        failures.append({'stage': 'diagnostic', 'errorType': type(exc).__name__, 'detail': str(exc)})
    if diagnostic_path.is_file():
        refs['diagnostic'] = d.snapshot(diagnostic_path)
        state = produced if produced is not None else diagnostic.check_progress(diagnostic_path)
        if 'preparation' in state['checkpoints']:
            try:
                diagnostic._continue_formal(diagnostic_root, produced)
            except Exception as exc:
                failures.append({'stage': 'formal', 'errorType': type(exc).__name__, 'detail': str(exc)})
            formal_path = diagnostic_root / 'preparation/progress.json'
            if formal_path.is_file():
                refs['formal'] = d.snapshot(formal_path)

    # Validate the complete view once, after the final external command. A
    # new independent audit still rederives it from the original artifacts.
    plan_ref = d.snapshot(plan_path)
    view = context_view(root, plan, index, refs['diagnostic'], refs['formal'])
    value = d.seal({'schemaVersion': CONTEXT, 'plan': plan_ref,
                   'contextIndex': index, **refs, 'failures': failures, 'view': view},
                  'contextResultIdentity')
    path = root / 'context-result.json'

    def check_publication(pending):
        if d.read(pending) != value:
            raise ValueError('PROJECT_CORPUS_CONTEXT_PUBLICATION_CHANGED')
        d.verify_snapshots([plan_ref, *(ref for ref in refs.values() if ref is not None)])
        if d.read(plan_path) != plan:
            raise ValueError('PROJECT_CORPUS_CONTEXT_PLAN_MISMATCH')

    publish_checked(path, value, check_publication)
    return d.snapshot(path)


def _context_status(value):
    view = value['view']; formal = view['formal']
    if view.get('translationStatus') == 'incomplete': return 'translation-incomplete'
    if value['failures'] or view['diagnostic'] is None or view['diagnostic']['status'] != 'complete':
        return 'blocked'
    if formal is None or formal['status'] != 'complete': return 'blocked'
    return 'evaluated-' + formal['evaluationStatus']


def derive(root, records, api_ref):
    root = Path(root).resolve(); plan = check_plan(root / 'plan.json')
    if not isinstance(records, list) or len(records) != len(plan['contexts']):
        raise ValueError('PROJECT_CORPUS_CONTEXT_DENOMINATOR_CHANGED')
    statuses = []; findings = []; views = []
    for i, (row, selected) in enumerate(zip(records, plan['contexts'])):
        if set(row) != {'contextId', 'attempt', 'result', 'failure'} or row['contextId'] != selected['contextId']:
            raise ValueError('PROJECT_CORPUS_RECORD_INVALID')
        if row['failure'] is not None:
            if row['result'] is not None or type(row['attempt']) is not int or row['attempt'] < 0:
                raise ValueError('PROJECT_CORPUS_FAILURE_CONFLICT')
            path = root / 'contexts' / ('%06d' % i) / ('%06d' % row['attempt']) / 'failure.json'
            failure = _child(row['failure'], path, d.read)
            if (set(failure) != {'errorType', 'detail', 'scope'} or
                    failure['scope'] != 'acquisition-diagnostic-not-validation-evidence' or
                    not all(isinstance(v, str) for v in failure.values())):
                raise ValueError('PROJECT_CORPUS_FAILURE_INVALID')
            statuses.append('blocked')
            continue
        if row['result'] is None:
            if row['attempt'] is not None and (type(row['attempt']) is not int or row['attempt'] < 0):
                raise ValueError('PROJECT_CORPUS_ATTEMPT_INVALID')
            statuses.append('not_run' if row['attempt'] is None else 'interrupted')
            continue
        if type(row['attempt']) is not int or row['attempt'] < 0:
            raise ValueError('PROJECT_CORPUS_ATTEMPT_INVALID')
        path = root / 'contexts' / ('%06d' % i) / ('%06d' % row['attempt']) / 'context-result.json'
        value = _child(row['result'], path, lambda p: check_context(p, plan, i))
        statuses.append(_context_status(value)); views.append(value['view'])
        findings.extend(value['view']['findings'])
    api = _child(api_ref, root / 'api-corpus/progress.json', api_corpus.check_progress)
    if api is not None:
        if plan['apiPlan'] is None or d.read(api['plan']['path']) != plan['apiPlan']:
            raise ValueError('PROJECT_CORPUS_API_PLAN_MISMATCH')
    return _shape(d.snapshot(root / 'plan.json'), plan, records, statuses, views, api_ref, api)


def _shape(plan_ref, plan, records, statuses, views, api_ref, api):
    order = {r['contextId']: i for i, r in enumerate(plan['contexts'])}
    views = sorted(views, key=lambda v: order[v['contextId']])
    findings = [finding for view in views for finding in view['findings']]
    accounted = all(s not in ('not_run', 'interrupted') for s in statuses)
    api_complete = plan['apiPlan'] is None or (api is not None and api['allTasksAccounted'])
    return {'schemaVersion': PROGRESS, 'plan': plan_ref,
            'records': records, 'apiProgress': api_ref, 'contextStatuses': statuses,
            'plannedContextCount': len(records), 'statusCounts': dict(sorted(Counter(statuses).items())),
            'allContextsAccounted': accounted, 'workflowAccounted': bool(accounted and api_complete),
            'allConfiguredStagesCompleted': bool(accounted and api_complete and
                all(s.startswith('evaluated-') for s in statuses) and (api is None or all(
                    s.startswith(('evaluated-', 'source-excluded-evaluated-')) for s in api['taskStatuses']))),
            'discoveredFindingCount': len(findings),
            'findingCountUnit': 'report-findings-per-registered-configuration',
            'discoveryCompleteForRegisteredContexts': len(views) == len(records) and
                all(v['discoveryStatus'] in ('checked-original-report', 'checked-original-attempt-report') for v in views),
            'translationOutcomeCounts': dict(sorted(Counter(
                r['translationOutcome'] or 'unclassified' for r in findings).items())),
            'contexts': views, 'api': api,
            'apiEvaluationConfigured': plan['apiPlan'] is not None,
            'upstreamCorpusCompletenessVerified': False,
            'semanticApproval': False, 'productionAcceptanceComplete': False,
            'scope': 'checked-original-workflow-accounting-not-program-or-upstream-corpus-proof'}


def check(path):
    path = Path(path).resolve(strict=True); value = d.read(path)
    checked(value, 'stateIdentity')
    expected = derive(path.parent, value['records'], value['apiProgress'])
    if {k: v for k, v in value.items() if k != 'stateIdentity'} != expected:
        raise ValueError('PROJECT_CORPUS_PROGRESS_REDERIVATION_MISMATCH')
    return value


def execute(manifest, output, *, max_contexts=None, resume=False):
    plan = make_plan(manifest)
    if max_contexts is not None and (type(max_contexts) is not int or max_contexts < 1):
        raise ValueError('PROJECT_CORPUS_BUDGET_INVALID')
    requested = Path(output).absolute()
    if requested.is_symlink(): raise ValueError('PROJECT_CORPUS_OUTPUT_LINK_UNSUPPORTED')
    root = requested.resolve()
    if not resume: root.mkdir(parents=True, exist_ok=False)
    if not root.is_dir(): raise ValueError('PROJECT_CORPUS_OUTPUT_REQUIRED')
    with lock(root):
        progress = root / 'progress.json'; api_ref = None
        if resume:
            state = check(progress)
            if d.read(state['plan']['path']) != plan:
                raise ValueError('PROJECT_CORPUS_RESUME_PLAN_CHANGED')
            records = state['records']; api_ref = state['apiProgress']
            statuses = state['contextStatuses']; views = state['contexts']; api_value = state['api']
        else:
            publish_checked(root / 'plan.json', plan, check_plan)
            records = [{'contextId': r['contextId'], 'attempt': None, 'result': None, 'failure': None}
                       for r in plan['contexts']]
            statuses = ['not_run'] * len(records); views = []; api_value = None
        plan_ref = d.snapshot(root / 'plan.json')
        def save():
            # Producer checkpoint only. Children are checked at acquisition;
            # resume and explicit audit reconstruct everything independently.
            publish(progress, _shape(plan_ref, plan, records, statuses, views, api_ref, api_value))
        save(); budget = len(records) if max_contexts is None else max_contexts
        for i, row in enumerate(records):
            if row['result'] is not None or row['failure'] is not None: continue
            if budget == 0: break
            budget -= 1
            parent = root / 'contexts' / ('%06d' % i); parent.mkdir(parents=True, exist_ok=True)
            attempts = [int(p.name) for p in parent.iterdir() if p.name.isdecimal()]
            row['attempt'] = max(attempts, default=-1) + 1
            statuses[i] = 'interrupted'
            save()  # Interrupted children are orphaned, never inferred checkpoints.
            folder = parent / ('%06d' % row['attempt'])
            try:
                row['result'] = acquire_context(folder, root / 'plan.json', plan, i)
                ref, content = d.snapshot_content(row['result']['path'])
                if ref != row['result']:
                    raise ValueError('PROJECT_CORPUS_CONTEXT_PUBLICATION_CHANGED')
                value = d.strict_json(content.raw)
                statuses[i] = _context_status(value); views.append(value['view'])
            except Exception as exc:
                folder.mkdir(exist_ok=True)
                from .native_project_evaluation import write
                failure_path = folder / 'failure.json'
                write(failure_path, {'errorType': type(exc).__name__, 'detail': str(exc),
                                    'scope': 'acquisition-diagnostic-not-validation-evidence'})
                row['result'] = None; row['failure'] = d.snapshot(failure_path)
                statuses[i] = 'blocked'
            save()
        if plan['apiPlan'] is not None and api_ref is None and all(r['result'] is not None or r['failure'] is not None for r in records):
            child = root / 'api-corpus'
            api_value = api_corpus.execute(plan['apiPlan']['input']['path'], child,
                max_tasks=len(plan['apiPlan']['tasks']), resume=(child / 'progress.json').is_file(),
                evaluate=True)
            api_ref = d.snapshot(child / 'progress.json')
            save()
        refs=[plan_ref,*[r[k] for r in records for k in ('result','failure') if r[k] is not None]]
        if api_ref is not None:refs.append(api_ref)
        return _read_published(progress,_shape(plan_ref,plan,records,statuses,views,api_ref,api_value),refs)

# Public readback owns a fresh, bounded verifier-source check.
check = _readonly_check(check)
