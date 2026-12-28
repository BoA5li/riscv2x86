"""Two-pass local and single-region L3 scheduling for independent, closed C programs."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path

from .l3_mechanism_selection import SCHEMA
from .l3_intent_requirements import parse_l3_requirement_manifest
from .translation_validation import program_artifact_from_dict
from .l3_trace_support import digest
from .l3_mechanism_selection import local_policy, LOCAL


def check(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


REGIONS = {'memory':'memory', 'control':'control', 'fence':'fence'}
ACCESS = ('memory.fragment-access','access_pattern','fragment')
SYNC = ('synchronization.fragment-events','synchronization','fragment')
BOUNDED = {'bounded_closed_program_fence':'boundedFenceIntentVerified',
           'bounded_immutable_instruction_stream':'boundedImmutableStreamVerified'}
TRANSFER = ('control.fragment-events','control_flow','fragment')


def configured_members(members, routes):
    """A register-only control trace additionally checks absence of data accesses."""
    if isinstance(routes, JointCandidate):
        # The whole-program observer also checks absence of data accesses
        # in proven scalar context. Keep discovery demand unchanged.
        return {loc: (('eligible', [ACCESS]) if status == 'not_applicable'
                      else (status, props)) for loc, (status, props) in members.items()}
    if set(routes.values()) != {'control'}:
        return members
    check(len(routes)==1 and routes.keys()==members.keys(), 'ambiguous control scope')
    loc, = routes
    check(members[loc] in [('eligible',[TRANSFER]), ('eligible',[TRANSFER,ACCESS])],
          'unsupported control obligations')
    return {loc:('eligible',[TRANSFER,ACCESS])}


def region_candidate(f, functions, source, report, ob):
    from .l3_mechanism_selection import plan as mechanism_plan
    from .l3_control_spec import spec as control_spec, samples, signature
    from .l3_memory_intent import memory_spec
    from .l3_trace_deployment import function_scope
    props = sorted((p['propertyId'],p['dimension'],p['unit']) for p in ob['requiredProperties'])
    sync = ob.get('synchronizationObligations')
    if sync is not None:
        check(sync.get('mechanismFamily')=='memory-fence' and sync.get('basisComplete') is True
              and props==[ACCESS,SYNC] and ob.get('logicalProjection') is None,
              'L3_FENCE_OBLIGATION_DOMAIN_UNSUPPORTED')
        from .l3_fence_spec import spec as fence_spec
        spec = fence_spec(f,functions)
        check(spec['obligations']==ob, 'L3_FENCE_DISCOVERY_DRIFT')
        kind = 'fence'
    elif props == [TRANSFER]:
        kind = 'control'
    elif props == [ACCESS]:
        kind = 'memory'
    else:
        raise ValueError('L3_REGION_OUTSIDE_SCOPE:'+str(props))
    _, selected = mechanism_plan([f],functions,{kind})
    check(selected==kind,'region mechanism mismatch')
    if kind=='control':
        control = control_spec(f,functions)
        fn, = [v for v in functions if v['functionId']==control['functionId']]
        samples(control,signature(fn))
    elif kind=='memory':
        memory_spec(f)
        function_scope(source,report,f)
    return kind


def profile(routes):
    kinds = set(routes)
    if kinds & REGIONS.keys():
        check(len(kinds)==1, 'L3_REGION_MIXED_BUILD_PROFILES')
        return next(iter(kinds))
    check(kinds and kinds <= LOCAL.keys() and local_policy(kinds), 'unknown local route')
    return 'projection' if 'projection' in kinds else 'rmw'


def inventory(source, reqs):
    members = {}
    prefix = str(source.resolve()) + ':'
    for r in reqs:
        fid = r['fragmentId']
        loc = fid.removeprefix(prefix)
        check(fid.startswith(prefix) and loc and loc not in members, 'foreign/duplicate location')
        props = sorted((p['propertyId'], p['dimension'], p['unit']) for p in r['requiredProperties'])
        status = r['eligibilityStatus']
        check(status in ('eligible', 'not_applicable') and bool(props) == (status == 'eligible')
              and len(props) == len(set(props)), 'invalid classification '+loc)
        members[loc] = (status, props)
    check(members, 'empty manifest')
    return members


def discovery_report(case, source, result):
    """Use the request to locate the output even for nested build directories."""
    from .evaluation import evaluation_request_from_dict
    raw = result.get('sourceProgramArtifact')
    check(isinstance(raw, dict), 'missing source program artifact')
    artifact = program_artifact_from_dict(raw)
    request = evaluation_request_from_dict(read(case/'evaluation-request.json'))
    work = (case/'work').resolve(strict=True)
    check((Path(request.source_root)/request.source_relative_path).resolve() == source.resolve(),
          'discovery source mismatch')
    output = (work/request.source_build.output_relative_path).resolve(strict=True)
    check(output.is_relative_to(work) and output == Path(artifact.artifact_path).resolve(strict=True),
          'source output mismatch')
    check(digest(output) == artifact.artifact_digest, 'source output digest mismatch')
    report = (work/request.translated_report).resolve(strict=True)
    check(report.is_relative_to(work), 'foreign discovery report')
    return report


def local_kind(ob, approval):
    """Screen candidates only. The local probe and observation replay remain mandatory."""
    ids = {p['propertyId'] for p in ob['requiredProperties']}
    sync = ob.get('synchronizationObligations') or {}
    if ob.get('logicalProjection') is not None:
        check(ids == {'memory.fragment-access'} and not sync, 'compound projection')
        return 'projection'
    check(sync.get('mechanismFamily') == 'atomic-rmw',
          'L3_LOCAL_OUTSIDE_SCOPE:' + ','.join(sorted(ids)))
    check(sync.get('basisComplete') is True, 'L3_LOCAL_SYNC_BASIS_REQUIRED')
    sequence = approval.get('l2LrscProofFacts') is not None
    expected = {'memory.fragment-access', 'synchronization.fragment-events'}
    if sequence:
        expected.add('control.fragment-events')
    check(ids == expected, 'L3_LOCAL_RMW_PROPERTY_MISMATCH')
    return 'local-lrsc' if sequence else 'local-atomic'


class JointCandidate(dict):
    """Location routes for eligible fragments, with all context members retained."""
    def __init__(self, routes, evidence):
        super().__init__(routes)
        self.evidence = evidence


def joint_candidate(source, findings, functions, reqs):
    from .l3_mechanism_selection import plan as mechanism_plan
    members = inventory(source, reqs)
    by_id = {f['fragment']['id']:f for f in findings}
    check(len(by_id)==len(findings) and set(by_id)=={r['fragmentId'] for r in reqs},
          'L3_JOINT_MEMBERSHIP')
    context = []
    bindings = {f['fragment']['compilerFragmentAuthority']['functionIdentity'] for f in findings}
    check(len(bindings)==1, 'L3_JOINT_ONE_ENTRY_REQUIRED')
    entries = [fn for fn in functions if fn['functionId'] in bindings]
    check(len(entries)==1 and entries[0].get('compilerJointScope'), 'L3_JOINT_COMPILER_SCOPE_REQUIRED')
    decision, kind = mechanism_plan(findings, functions, {'joint'})
    check(kind=='joint' and decision['complete'] is True and decision['semanticApproval'] is False
          and decision['productionAcceptanceComplete'] is False, 'L3_JOINT_INVALID_PLAN')
    indexed = {m['fragmentId']:m for m in decision['members']}
    check(len(indexed)==len(decision['members'])==len(reqs)
          and set(indexed)=={r['fragmentId'] for r in reqs}, 'L3_JOINT_MEMBERSHIP')
    for req in reqs:
        m = indexed[req['fragmentId']]
        ob = m['obligations']
        if req['eligibilityStatus']=='not_applicable':
            # Discovery deliberately omits the scalar absence-of-access check
            # and its target relation. Rebuild that classification before
            # retaining this member as context, never as a demanded access.
            from .l3_discovery import _classify
            rebuilt, props = _classify(dict(finding=by_id[req['fragmentId']],
                compilerFunctions=functions, translationArtifact=dict(
                    proof_identity=req['proofIdentity'],
                    effect_relation_set_identity=ob['approvedTargetRelationIdentity'])))
            check(not props and rebuilt==ob and req['intentKind']=='none'
                  and req['approvedTargetRelationIdentity']=='', 'L3_JOINT_CONTEXT_DRIFT')
            context.append(req['fragmentId'])
        else:
            check(ob['requiredProperties']==req['requiredProperties']
                  and ob['approvedTargetRelationIdentity']==req['approvedTargetRelationIdentity'],
                  'L3_JOINT_DISCOVERY_DRIFT')
        check(m['mechanism']=='joint' and m['status']=='static_prerequisites_satisfied'
              and ob.get('logicalProjection') is None
              and ob['programId']==decision['programId']
              and all(ob[k]==req[k] for k in ('fragmentId','programId','proofIdentity')), 'L3_JOINT_DISCOVERY_DRIFT')
    routes = {loc:'joint' for loc,(status,_) in members.items() if status=='eligible'}
    check(routes, 'L3_JOINT_EMPTY_DEMAND')
    return JointCandidate(routes, dict(planIdentity=decision['planIdentity'],
        jointSpecIdentity=decision['jointSpecIdentity'], memberCount=len(members),
        contextFragments=context, eligibleCount=len(routes), executionAttempted=False, semanticApproval=False))


def replay_demand(result, reqs, findings, functions):
    """Check all discovery decisions before any route can short-circuit planning."""
    from .l3_discovery import _classify
    from .translation_validation import translation_artifact_from_dict
    attempts = result['attempts']
    indexed = {a['fragmentId']: a for a in attempts}
    check(len(indexed) == len(attempts) == len(reqs) and indexed.keys() == findings.keys(),
          'L3_DISCOVERY_ATTEMPT_MEMBERSHIP')
    obligations = {}
    for req in reqs:
        fid = req['fragmentId']
        attempt = indexed[fid]
        artifact = translation_artifact_from_dict(attempt['translationArtifact'])
        check(fid not in obligations and artifact.fragment_id == fid
              and attempt['findingId'] == req['findingId']
              and artifact.proof_identity == req['proofIdentity'], 'L3_DISCOVERY_ATTEMPT_BINDING')
        ob, props = _classify(dict(finding=findings[fid], compilerFunctions=functions,
            translationArtifact=dict(proof_identity=artifact.proof_identity,
                effect_relation_set_identity=artifact.effect_relation_set_identity)))
        sync = ob.get('synchronizationObligations')
        check(ob['programId'] == req['programId'] and props == req['requiredProperties']
              and (sync is None or (sync['basisComplete'] is True and bool(props)))
              and req['eligibilityStatus'] == ('eligible' if props else 'not_applicable')
              and (req['intentKind'] == 'none') == (not props)
              and req['approvedTargetRelationIdentity'] ==
                  (artifact.effect_relation_set_identity if props else ''),
              'L3_DISCOVERY_DEMAND_DRIFT:' + fid)
        obligations[fid] = ob
    return obligations


def plan(source, result, reqs, report):
    from .mechanism_route_checks import compiler_bound_findings
    from .l3_atomic_spec import spec
    from .l3_intent_requirements import classify_l3_requirements
    check(classify_l3_requirements(read(report)).to_dict() ==
          result['translationEvaluationLink']['l3Requirements'], 'stale discovery manifest')
    findings, snapshot = compiler_bound_findings(source, report)
    by_id = {f['fragment']['id']: f for f in findings}
    check(len(by_id)==len(findings)==len(reqs) and set(by_id) == {r['fragmentId'] for r in reqs}, 'fragment coverage')
    obligations = replay_demand(result, reqs, by_id, snapshot['functions'])
    routes = {}
    for r in reqs:
        fid = r['fragmentId']
        f = by_id[fid]
        if r['eligibilityStatus'] == 'not_applicable':
            continue
        ob = obligations[fid]
        sync = ob.get('synchronizationObligations')
        if (len(reqs)>1 and ob.get('logicalProjection') is None
                and (sync is None or sync.get('mechanismFamily')=='memory-fence')):
            return joint_candidate(source, findings, snapshot['functions'], reqs)
        if sync is not None and sync.get('mechanismFamily')!='atomic-rmw':
            check(sync.get('mechanismFamily')=='memory-fence',
                  'L3_REGION_SPECIALIZED_CONTRACT_REQUIRED:'+str(sync.get('mechanismFamily')))
            check(len(reqs)==1, 'L3_REGION_MULTI_FRAGMENT_PLAN_REQUIRED')
            kind = region_candidate(f,snapshot['functions'],source,report,ob)
        elif ob.get('logicalProjection') is None and sync is None:
            check(len(reqs)==1, 'L3_REGION_MULTI_FRAGMENT_PLAN_REQUIRED')
            kind = region_candidate(f,snapshot['functions'],source,report,ob)
        else:
            kind = local_kind(ob, f.get('approvalArtifact') or {})
        if kind in ('local-atomic','local-lrsc'):
            seq = kind == 'local-lrsc'
            probe = spec(f, snapshot['functions'], _sequence=seq, _local_probe=True)
            check('probeIdentity' in probe and bool(probe.get('sequence')) == seq, 'missing local proof')
        routes[fid[len(str(source.resolve()))+1:]] = kind
    return routes


def coverage(c, members, executed, *, direct_region=False, bounded=None):
    props = Counter(p[0] for _, items in members for p in items)
    statuses = Counter(s for s, _ in members)
    n = statuses['eligible']
    bounded = Counter(bounded or {})
    completed = sum(bounded.values())
    check(all(scope in BOUNDED for scope,_ in bounded) and completed<=n and not (completed and executed),
          'bounded coverage conflict')
    done = n if executed else completed
    expected = dict(intentClassification=len(members), eligibility=n, attempted=done,
                    completeExecution=done, architecturalIntentVerified=done-completed, notRun=n-done,
                    inconclusive=0)
    # SYSTEM and diagnostic claims have dedicated consumers outside auto-local.
    for metric in ('boundedSystemIntentVerified', 'diagnosticVerified'):
        if metric in c['counts']:
            expected[metric] = 0
    check('error' not in c and 'boundedSystemEvidence' not in c,
          'conflicting local coverage evidence')
    for scope, metric in BOUNDED.items():
        if completed or metric in c['counts']:
            expected[metric] = sum(v for (k,_),v in bounded.items() if k==scope)
    for k, v in expected.items():
        check(type(c['counts'][k]) is int and c['counts'][k] == v, 'coverage '+k)
    pending = Counter() if executed else props.copy()
    if completed:
        for (_, properties), count in bounded.items():
            for prop in properties:
                pending[prop] -= count
        check(all(v>=0 for v in pending.values()),'bounded property mismatch')
    check(type(c['recognizedFragmentCount']) is int and c['recognizedFragmentCount'] == len(members), 'coverage recognizedFragmentCount')
    for k, v in dict(eligibilityCounts=dict(statuses),
                     requiredPropertyCounts=dict(props), uninvokedPropertyCounts=dict(+pending),
                     providerInvocationCounts={'automatic':completed} if completed else ({'explicit':done} if done and not direct_region else {})).items():
        check(isinstance(c[k], dict) and all(type(n) is int and n >= 0 for n in c[k].values())
              and c[k] == v, 'coverage '+k)
    check(not c.get('coverageErrorCases') and not c.get('unclassifiedWithoutRequirement'), 'coverage gaps')


def region_evidence(result, expected, backend, pin):
    """Tie the independent production replay to this invocation and selected backend."""
    from .l3_production_acceptance import audit_evaluation, _detail
    audit = audit_evaluation(result)
    attempt, = result['attempts']
    layer, = [x for x in attempt['validation']['layers'] if x['level']=='L3']
    detail = _detail(layer)
    fid = attempt['fragmentId']
    fragment, = audit['fragments']
    check(audit['status']=='verified' and fragment['fragmentId']==fid
          and fragment['resultIdentity']==detail['fragmentResult']['resultIdentity']
          and audit['requirementManifestIdentity']==result['translationEvaluationLink']['l3Requirements']['manifestIdentity'],
          'region replay mismatch')
    markers = [name for name,key in [('control','controlDeployment'),('memory','traceDeployment'),('fence','fenceDeployment')]
               if detail.get(key) is not None]
    check(markers==[expected], 'region evidence route mismatch')
    if expected=='fence':
        check(fragment['claimScope']=='architectural_intent' and fragment['independentResultAuditComplete'] is True
              and fragment['productionAcceptanceComplete'] is True and fragment['physicalMicroarchitectureClaimed'] is False,
              'fence claim scope mismatch')
    path = Path(detail['contractPath'])
    contract = read(path)
    check(digest(path)==detail['contractDigest'] and
          Path(contract['backendPath']).resolve()==backend and
          contract['backendDigest']==pin==digest(backend), 'region backend binding mismatch')
    return fid


class ReplayedRoutes(dict):
    """Keep observations separate from the set of required routes."""
    def __init__(self):
        super().__init__()
        self.retry_observations = {}


def observed_retries(detail):
    from .l3_local_sync_evidence import retry_coverage
    from .l3_trace_support import require_json_match
    control = detail['comparison'][TRANSFER[0]]
    check(control['coverageScope'] == 'observed-paths-only'
          and control['retryCountEqualityClaimed'] is False, 'invalid retry scope')
    observed = {side: retry_coverage([row['attempts'] for row in
                detail['platformReports'][side]['facts']['attempts']])
                for side in ('source', 'target')}
    require_json_match(observed, control['retryCoverage'], 'retry observation mismatch')
    return dict(coverageScope='observed-paths-only', retryCountEqualityClaimed=False,
                retryCoverage=observed)


def actual(source, result):
    from .l3_production_acceptance import audit_evaluation
    audit = audit_evaluation(result)
    routes = ReplayedRoutes()
    prefix = str(source.resolve())+':'
    for a in result['attempts']:
        for layer in a['validation']['layers']:
            if layer['level'] == 'L3':
                loc = a['fragmentId'].removeprefix(prefix)
                check(a['fragmentId'].startswith(prefix) and loc not in routes, 'duplicate/foreign execution')
                detail = json.loads(layer['detail'])
                routes[loc] = detail['contract']['kind']
                if routes[loc] == 'local-lrsc':
                    routes.retry_observations[loc] = observed_retries(detail)
    check(audit['status']=='verified' and audit['programExecutionUnitCount']==len(routes), 'replay')
    return routes


def batch(args, folder, selected=None, selection=None):
    from .automatic_batch_cli import prepare_automatic_inventory
    from .batch_evaluation_cli import run_batch_evaluation
    inv = folder/'inventory'
    prepare_automatic_inventory(args.input, inv, frontend=args.frontend,
        timeout=args.timeout_seconds, closed_program=selection is None and not args.plan_only,
        selected_sources=selected, l3_mechanism_selections=selection)
    result = run_batch_evaluation(inv/'cases', folder/'batch', jobs=args.jobs)
    rows = {row['caseId']: row for row in result['cases']}
    check(len(rows) == len(result['cases']) == result['caseCount'] > 0, 'invalid batch membership')
    return result, rows


def joint_evidence(result, report, source, candidate, backend, pin):
    """Bind a single independently replayed capture to this discovery plan."""
    from .l3_joint_route import audit_result
    from .l2_compiler_interface import REQUIREMENTS, audit_checks
    manifest = result['translationEvaluationLink']['l2Requirements']
    check(manifest['schemaVersion'] == REQUIREMENTS, 'joint requires static L2')
    counts = audit_checks(result, manifest['requirements'])
    plan = candidate.evidence
    check(not counts['invalid'] and counts['verified'] == counts['required']
          and counts['resultFragments'] == counts['requiredFragments'] == plan['memberCount'],
          'incomplete joint interface')
    expected = {str(source.resolve()) + ':' + loc for loc in candidate}
    context = set(plan['contextFragments'])
    check(not expected & context and len(expected | context) == plan['memberCount']
          and len(expected) == plan['eligibleCount'], 'invalid joint partition')
    audit = audit_result(result)
    check(audit['status'] == 'verified' and audit['independentResultAuditComplete'] is True
          and audit['productionAcceptanceComplete'] is True
          and audit['captureGroupCount'] == audit['programExecutionUnitCount'] == 1
          and {f['fragmentId'] for f in audit['fragments']} == expected | context,
          'incomplete joint replay')
    captures = set()
    for attempt in result['attempts']:
        detail = json.loads(attempt['validation']['layers'][3]['detail'])
        captures.add((Path(detail['jointCapturePath']).resolve(), detail['jointCaptureDigest']))
    (path, sha), = captures
    group = read(path)
    deployment = group['deployment']
    spec = deployment['spec']
    check(digest(path) == sha and Path(group['backendPath']).resolve() == backend
          and group['backendDigest'] == pin == digest(backend)
          and Path(deployment['inputs']['report']).resolve() == report
          and Path(deployment['inputs']['source']).resolve() == source.resolve()
          and spec['specIdentity'] == plan['jointSpecIdentity']
          and {m['fragmentId'] for m in spec['members']} == expected | context
          and all(m['kind'] == 'scalar' for m in spec['members'] if m['fragmentId'] in context),
          'joint capture binding mismatch')


def inspect(folder, row, source, executed, *, region=None, backend=None, pin=None, joint=None):
    case = folder/'batch/cases'/row['caseId']
    path = folder/'batch'/row['resultPath']
    check(path.resolve() == (case/'evaluation-result.json').resolve(), 'foreign case')
    result = read(path)
    reqs = parse_l3_requirement_manifest(result['translationEvaluationLink']['l3Requirements']).requirements
    members = inventory(source, reqs)
    check(not any(row.get(k) for k in ('l3BoundedFenceResults','l3ImmutableStreamResults',
                                      'l3BoundedSystemResults')), 'unexpected bounded route')
    check(row['status']=='verified' and result['status']=='verified' and
          all(row['programValidationLevels'][k]=='verified' for k in
              (('L0','L1','L2','L3') if executed else ('L0','L1','L2'))),
          'incomplete prerequisites: '+str(row.get('reasonCodes')))
    coverage(row['l3Coverage'], list(members.values()), executed, direct_region=joint is not None or region in ('control','fence'))
    report = discovery_report(case,source,result)
    if joint is not None:
        check(executed and not region, 'ambiguous joint execution')
        joint_evidence(result, report, source, joint, backend, pin)
        routes = {loc:'joint' for loc in members}
    elif region:
        check(executed and len(members)==1, 'invalid region evidence scope')
        fid = region_evidence(result,region,backend,pin)
        check(reqs[0]['fragmentId']==fid, 'foreign region evidence')
        routes = {next(iter(members)):region}
    else:
        routes = actual(source,result) if executed else plan(source,result,reqs,report)
    check(set(routes)=={loc for loc,(status,_) in members.items() if status=='eligible'},
          'incomplete routes')
    return members, routes


def bounded_result(folder, row, source):
    """Only the closed-program evaluator can finish a case during discovery."""
    from .closed_program import CONTRACT
    from .closed_program_evidence import audit
    from .l3_trace_support import require_json_match
    case = folder/'batch/cases'/row['caseId']
    path = folder/'batch'/row['resultPath']
    check(path.resolve()==(case/'evaluation-result.json').resolve(), 'foreign bounded case')
    result = read(path)
    check(result['validationPlan']['experimentContractId']==CONTRACT
          and result['status']==row['status']=='verified'
          and all(row['programValidationLevels'][k]=='verified' for k in ('L0','L1','L2','L3')),
          'bounded prerequisites')
    # Closed-program resolution changes the build paths after the initial
    # request was saved. Its independent audit checks both resolved binaries.
    request = read(case/'evaluation-request.json')
    check('--closed-program' in request['translationCommand']
          and (Path(request['sourceRoot'])/request['sourceRelativePath']).resolve()==source.resolve(),
          'bounded source mismatch')
    req, = parse_l3_requirement_manifest(result['translationEvaluationLink']['l3Requirements']).requirements
    members = inventory(source,[req])
    evidence = audit(result,case/'work')
    inputs = read(case/'work/closed-build.json')['inputs']
    check(inputs.get(str(source))==digest(source), 'bounded build source mismatch')
    from .closed_program_intent import checked_scope
    scope = checked_scope(req, evidence)
    check(not row.get('l3BoundedSystemResults'), 'conflicting bounded SYSTEM evidence')
    for key, expected in zip(('l3BoundedFenceResults','l3ImmutableStreamResults'),BOUNDED):
        require_json_match(row[key], [evidence] if scope==expected else [], 'bounded summary mismatch')
    token = (scope,tuple(p['propertyId'] for p in req['requiredProperties']))
    coverage(row['l3Coverage'],list(members.values()),False,bounded=[token])
    return members,token


def schedule(records, available):
    groups = defaultdict(list)
    for key, record in records.items():
        if record['status'] != 'discovered':
            continue
        kinds = set(record['routes'].values())
        if isinstance(record['routes'], JointCandidate):
            record['jointPlan'] = record['routes'].evidence
        if not kinds:
            record['status'] = 'not_applicable'
            continue
        try:
            if isinstance(record['routes'], JointCandidate):
                check(kinds == {'joint'}, 'mixed joint mechanisms')
                record['profile'] = 'joint'
            else:
                record['profile'] = profile(kinds)
            missing = sorted(kinds - available)
            check(not missing, 'missing backends: '+str(missing))
        except ValueError as exc:
            record.update(status='blocked', error=str(exc))
            continue
        record['status'] = 'planned'
        groups[tuple(sorted(kinds))].append(key)
    return groups


def acceptance_ledger(records, aggregates):
    """Partition raw discovery obligations by acceptance, independently of replay totals."""
    declared, accepted, pending, anchors = (Counter() for _ in range(4))
    bounded = defaultdict(Counter)
    unknown = []
    for key, rec in records.items():
        demand = rec.get('demand')
        if not isinstance(demand, dict) or any(type(n) is not int or n <= 0 for n in demand.values()):
            unknown.append(key)
            continue
        declared.update(demand)
        status = rec['status']
        group = '+'.join(sorted(set(rec.get('routes', {}).values())))
        if aggregates.get('discovery') != 'verified':
            pending.update(demand)
        elif status == 'bounded_verified':
            bounded[rec['claimScope']].update(demand)
        elif status == 'verified' and aggregates.get(group) == 'verified':
            raw = Counter(demand)
            if rec.get('profile') == 'fence':
                check(raw == Counter([ACCESS[0], SYNC[0]]), 'unexpected fence demand')
                anchors[ACCESS[0]] += raw.pop(ACCESS[0])
            accepted.update(raw)
        else:
            pending.update(demand)
    check(declared == accepted + anchors + pending + sum(bounded.values(), Counter()),
          'L3_PROPERTY_ACCOUNTING_MISMATCH')
    return dict(declared=dict(declared), accepted=dict(accepted), fenceAnchors=dict(anchors),
                bounded={scope:dict(counts) for scope,counts in bounded.items()},
                pending=dict(pending), unknownDemandCases=sorted(unknown))


def dispatch(args):
    root = args.output_directory.resolve()
    inp = args.input.resolve(strict=True)
    check(root != inp and inp not in root.parents, 'output must be outside input')
    root.mkdir(parents=True,exist_ok=False)
    sources = [inp] if inp.is_file() else sorted(p for p in inp.rglob('*.c') if not p.name.endswith('.harness.c'))
    check(sources and all(p.is_file() and p.resolve()==p for p in sources), 'invalid source set')
    hashes = {p:digest(p) for p in sources}
    discovery = root/'discovery'
    print('Discovery', discovery, flush=True)
    result, rows = batch(args, discovery, frozenset(sources))
    records, paths, seen, errors = {}, {}, set(), {}
    all_members, bounded = [], []
    aggregates = {}
    for key,row in rows.items():
        rec = records[key] = dict(status='blocked', reasons=row.get('reasonCodes',[]))
        try:
            request = read(discovery/'batch/cases'/key/'evaluation-request.json')
            src = (Path(request['sourceRoot'])/request['sourceRelativePath']).resolve()
            check(src in hashes and src not in seen and digest(src)==hashes[src], 'source mismatch')
            seen.add(src)
            paths[key] = src
            rec.update(source=str(src), sourceDigest=hashes[src],
                       demand=row.get('l3Coverage',{}).get('requiredPropertyCounts'))
            if row.get('l3BoundedFenceResults') or row.get('l3ImmutableStreamResults'):
                check(not args.plan_only, 'unexpected bounded execution during planning')
                members, token = bounded_result(discovery,row,src)
                bounded.append(token)
                all_members.extend(members.values())
                rec.update(status='bounded_verified',members=members,claimScope=token[0],demand=dict(Counter(token[1])),
                           batchIdentity=result['batchIdentity'])
                print(key, token[0], flush=True)
                continue
            members,routes = inspect(discovery,row,src,False)
            all_members.extend(members.values())
            rec.update(status='discovered',members=members,routes=routes,
                       demand=dict(Counter(p[0] for _,props in members.values() for p in props)))
        except Exception as exc:
            rec['error'] = repr(exc)
        print(key,rec.get('routes',rec.get('error')),flush=True)
    check(seen==set(sources), 'discovery membership mismatch')
    if all(r['status'] in ('discovered','bounded_verified') for r in records.values()):
        try:
            coverage(result['l3Coverage'],all_members,False,**({'bounded':bounded} if bounded else {}))
            aggregates['discovery'] = 'verified'
        except Exception as exc:
            aggregates['discovery'] = 'rejected'
            errors['discovery'] = repr(exc)
    else:
        aggregates['discovery'] = 'not_checked'
    catalog = {k:(args.backends/d/'backend.json').resolve() for k,d in {**LOCAL,**REGIONS,'joint':'joint'}.items()}
    pins = {k:digest(path) for k,path in catalog.items() if path.is_file()}
    groups = schedule(records,set(pins))
    (root/'plan.json').write_text(json.dumps(dict(discovery=result['batchIdentity'],cases=records,
        backendDigests=pins),indent=2))
    if 'discovery' in errors:
        for rec in records.values():
            if rec['status'] == 'planned':
                rec.update(status='blocked', error='discovery aggregate rejected')
    elif not args.plan_only:
        for kinds,keys in groups.items():
            name = '+'.join(kinds)
            folder = root/name
            print('Executing',name,keys,flush=True)
            try:
                selection = root/(name+'.json')
                selection.write_text(json.dumps(dict(schemaVersion=SCHEMA,
                    backends={k:str(catalog[k]) for k in kinds})))
                check(all(digest(catalog[k])==pins[k] for k in kinds), 'changed backend')
                check(all(digest(paths[k])==hashes[paths[k]] for k in keys), 'changed input')
                configured, output = batch(args,folder,frozenset(paths[k] for k in keys),selection)
                check(set(output)==set(keys), 'configured membership mismatch')
                check(all(digest(catalog[k])==pins[k] for k in kinds), 'changed backend')
                region = name if name in REGIONS else None
                options = dict(region=region,backend=catalog[name],pin=pins[name]) if region else {}
                expected = {k:configured_members(records[k]['members'],records[k]['routes']) for k in keys}
                try:
                    coverage(configured['l3Coverage'],
                             [m for k in keys for m in expected[k].values()],True,
                             **({'direct_region':True} if name in ('control','fence','joint') else {}))
                    aggregates[name] = 'verified'
                except Exception as exc:
                    # Still replay each member to locate the cause of an aggregate failure.
                    aggregates[name] = 'rejected'
                    errors[name] = repr(exc)
                for key in keys:
                    rec = records[key]
                    try:
                        if name == 'joint':
                            options = dict(joint=rec['routes'],backend=catalog[name],pin=pins[name])
                        members, routes = inspect(folder,output[key],paths[key],True,**options)
                        expected_routes = ({loc:'joint' for loc in expected[key]}
                                           if name == 'joint' else rec['routes'])
                        check(members==expected[key] and routes==expected_routes, 'route or demand drift')
                        check(digest(paths[key])==rec['sourceDigest'], 'input drift')
                        if isinstance(routes, ReplayedRoutes) and routes.retry_observations:
                            rec['retryObservations'] = routes.retry_observations
                        if region=='fence':
                            # A fence has proof anchors, not data accesses. Keep
                            # the full raw manifest but count the negative check separately.
                            rec['claimScope']='ordinary-rw-fence-region'
                            rec['additionalChecks']=[ACCESS[0]]
                        if name == 'joint':
                            rec['jointExecution'] = dict(captureGroupCount=1, replayVerified=True)
                            rec['additionalChecks'] = [ACCESS[0]] * len(rec['jointPlan']['contextFragments'])
                        elif members != rec['members']:
                            rec['additionalChecks'] = ['memory.fragment-access']
                        rec.update(status='verified',batchIdentity=configured['batchIdentity'])
                    except Exception as exc:
                        rec.update(status='blocked',error=repr(exc))
            except Exception as exc:
                aggregates[name] = 'not_checked'
                errors[name] = repr(exc)
                for key in keys:
                    records[key].update(status='blocked',error=repr(exc))
    counts = Counter(r['status'] for r in records.values())
    verified = [r for r in records.values() if r['status']=='verified']
    # Per-program replay and aggregate acceptance are independent facts.
    outstanding = Counter()
    for record in records.values():
        if record['status'] not in ('verified', 'not_applicable','bounded_verified'):
            outstanding.update(record.get('demand') or {})
    ledger = acceptance_ledger(records, aggregates)
    summary = dict(propertyAcceptance=ledger, boundedScopes=dict(Counter(scope for scope,_ in bounded)),additionalChecks=dict(Counter(p for r in verified for p in r.get('additionalChecks',[]))),
        aggregateCoverage=aggregates, unverifiedDeclaredProperties=dict(outstanding),
        planOnly=args.plan_only, statusCounts=dict(counts), errors=errors,
        verifiedRoutes=dict(Counter(v for r in verified for v in r['routes'].values())),
        verifiedProperties=dict(Counter(p[0] for r in verified for _,props in r['members'].values() for p in props
                                        if not (r.get('profile')=='fence' and p==ACCESS))),
        providerSelection='explicit-catalog', cases=records,
        allPassed=not ledger['pending'] and not ledger['unknownDemandCases'] and not args.plan_only and not errors and not counts['blocked'] and
                  len(verified)+len(bounded)+counts['not_applicable']==len(records))
    (root/'summary.json').write_text(json.dumps(summary,indent=2))
    print(json.dumps({k:v for k,v in summary.items() if k!='cases'}))
    return 3 if errors or counts['blocked'] else 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('input','frontend','backends','output-directory'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--closed-program',required=True,action='store_true',
                   help='Declare private ordinary WB memory and trusted libc without async observers')
    p.add_argument('--plan-only',action='store_true',help='Run discovery without configured local observations')
    p.add_argument('--jobs',type=int,default=1)
    p.add_argument('--timeout-seconds',type=int,default=600)
    try:
        return dispatch(p.parse_args(argv))
    except Exception as exc:
        print(json.dumps(dict(status='inconclusive',error=repr(exc))))
        return 2
