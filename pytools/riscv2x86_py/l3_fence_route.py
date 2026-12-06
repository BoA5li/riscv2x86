"""Normal-production fence capture, property comparison and independent replay."""
import json
from pathlib import Path
import shutil
import subprocess
from .l3_trace_support import digest,identity,save,require_json_document,require_json_match
from .l3_fence_spec import CAPABILITY,LIMITS
from .l3_fence_backend import validate as backend_validate,capture,parse_capture,command
from .l3_fence_deployment import prepare as deploy,validate as replay_deployment
from .l3_intent_requirements import parse_l3_requirement_manifest
from .l3_evidence_closure import close_fragment,validate_fragment_against_requirement
from .translation_validation import ValidationLayerResult,ValidationLevel,ValidationProfile
from .validation_status import ValidationStatus

SCHEMA='riscv2x86.fence-trace-route.v1'
CONTRACT='riscv2x86.fence-trace-contract.v1'


from .l3_fence_compare import report,comparison
from .l3_mechanism_contract import FENCE, derive as derive_mechanism, load as load_mechanism
from .l3_scoped_policy import CLAIM_SCOPE, INTERFACE_SCOPE, POLICY, interface_prerequisites, scoped_properties


def mechanism_comparison(reports, spec):
    basis = spec['obligations']['synchronizationObligations']['basis']
    reasons = []
    for side in ('source', 'target'):
        row = reports[side]
        contract = basis[side + 'OrderingContract']
        events = row['fenceEvents']
        if not events or any(not event['completed'] for event in events):
            return {'status': 'inconclusive', 'reasonCodes': ['l3.mechanism.incomplete-region:' + side]}
        if (row['mechanism']['kind'] != 'ordinary-rw-fence'
                or row['mechanism']['orderedPairs'] != contract['orderedPairs']
                or row['mechanism']['memoryDomain'] != contract['memoryDomain']):
            reasons.append('l3.mechanism.contract-mismatch:' + side)
    return {'status': 'failed' if reasons else 'verified', 'reasonCodes': sorted(reasons)}


def required_properties(requirement, scoped):
    return scoped_properties(requirement) if scoped else requirement['requiredProperties']


def build_scoped(config):
    extra = {'contractPath', 'contractDigest', 'sourceCommand', 'targetCommand'}
    if isinstance(config, dict) and config.get('scopePolicy') == POLICY and not extra & config.keys():
        return build_route({key: value for key, value in config.items() if key != 'scopePolicy'},
                           direct_scoped=True)
    if not isinstance(config, dict) or not extra <= config.keys():
        raise ValueError('L3_MECHANISM_PROVIDER_CONFIG_INVALID')
    return build_route({key: value for key, value in config.items() if key not in extra},
                       provider_config={key: config[key] for key in extra})


def verify_scoped(detail, contract, artifact, source, target, prior):
    if detail.get('physicalMicroarchitectureClaimed') is not False:
        raise ValueError('L3_MECHANISM_REPORT_SCOPE_INVALID')
    captured = replay(detail, source, target, artifact, scoped=True)
    requirement = captured['requirement']
    if (detail.get('providerContractIdentity') != contract.identity
            or contract.fragment_id != requirement['fragmentId']
            or contract.requirement_identity != requirement['requirementIdentity']):
        raise ValueError('L3_MECHANISM_REPLAY_BINDING_MISMATCH')
    fragment, cmp = dimensions(captured, detail['platformReports'], detail['executionBindings'],
                               artifact, source, target, prior, INTERFACE_SCOPE, contract)
    require_json_match(fragment, detail['fragmentResult'], 'L3_MECHANISM_RESULT_REPLAY_MISMATCH')
    require_json_match(cmp, detail['comparison'], 'L3_MECHANISM_COMPARISON_REPLAY_MISMATCH')



def dimensions(contract,reports,bindings,artifact,source,target,prior,l2_scope,provider_contract=None):
    req = contract['requirement']
    spec = contract['deployment']['spec']
    scoped = provider_contract is not None
    scope = CLAIM_SCOPE if scoped else 'architectural_intent'
    results = ({'executionMechanism': mechanism_comparison(reports, spec)}
               if scoped else comparison(reports, spec))
    items = []
    execution=identity({'context':bindings['source']['contextIdentity'],'reports':reports,'deployment':contract['deployment']['deploymentIdentity']})
    for prop in required_properties(req, scoped):
        cmp=results['executionMechanism' if scoped else
                    'synchronization' if prop['dimension']=='synchronization' else 'memory']
        body={'schemaVersion':'riscv2x86.l3-dimension-result.v1','fragmentId':req['fragmentId'],'programId':req['programId'],**prop,
              'status':cmp['status'],'claimScope':scope,'requirementIdentity':req['requirementIdentity'],
              'profileIdentity':req['profileIdentity'],'contractIdentity':provider_contract.identity if scoped else contract['contractIdentity'],
              'translationArtifactIdentity':artifact.identity,'sourceArtifactIdentity':source.artifact_digest,'targetArtifactIdentity':target.artifact_digest,
              'sourceReportIdentity':identity(reports['source']),'targetReportIdentity':identity(reports['target']),
              'sourceEnvironmentIdentity':identity(reports['source']['environment']),'targetEnvironmentIdentity':identity(reports['target']['environment']),
              'executionIdentity':execution,'comparisonEvidenceIdentity':identity({'property':prop,'comparison':cmp}),
              'l0EvidenceIdentity':prior[0].evidence_identity,'l1EvidenceIdentity':prior[1].evidence_identity,'l2EvidenceIdentity':prior[2].evidence_identity,
              'l2ClaimScope':l2_scope,'declaredLimitations':sorted(LIMITS),'uncoveredEffects':[],'reasonCodes':cmp['reasonCodes']}
        items.append(dict(body,resultIdentity=identity(body)))
    return close_fragment(req,items,claim_scope=scope),results


def replay(detail,source,target,artifact, *, scoped=False):
    require_json_document(detail,'L3_FENCE_REPLAY_JSON_INVALID')
    contract_path=Path(detail['contractPath'])
    if digest(contract_path)!=detail['contractDigest']:raise ValueError('L3_FENCE_CONTRACT_CHANGED')
    contract=json.loads(contract_path.read_text())
    if contract.get('schemaVersion')!=CONTRACT or contract.get('contractIdentity')!=identity({k:v for k,v in contract.items() if k!='contractIdentity'}):raise ValueError('L3_FENCE_CONTRACT_IDENTITY_INVALID')
    if contract['fencePolicy']!='executed-fence-and-approved-ordering-contract.v1' or contract['limitations']!=sorted(LIMITS):raise ValueError('L3_FENCE_CONTRACT_POLICY_CHANGED')
    if digest(contract['backendPath'])!=contract['backendDigest']:raise ValueError('L3_FENCE_BACKEND_SELECTION_CHANGED')
    backend=backend_validate(contract['backendPath']);deployment=replay_deployment(contract['deployment'],backend,source,target)
    from .l3_intent_ingress import validate_receipt
    from .l3_intent_requirements import classify_l3_requirements
    data=json.loads(Path(deployment['inputs']['report']).read_text())
    findings = [row for row in data['findings'] if row['fragment']['id'] == artifact.fragment_id]
    if len(findings) != 1:
        raise ValueError('L3_FENCE_REPLAY_FINDING_REQUIRED')
    profile=validate_receipt(findings[0],artifact,deployment['inputs']['source'],deployment['inputs']['report'])
    requirements = [row for row in classify_l3_requirements(data).requirements
                    if row['fragmentId'] == artifact.fragment_id]
    if (len(requirements)!=1 or contract['requirement']!=requirements[0]
            or profile.observation_boundary_identity!=deployment['spec']['specIdentity']
            or profile.observation_boundary_kind!='compiler-fence-region'
            or tuple(profile.source_capabilities)!=(CAPABILITY,) or tuple(profile.target_capabilities)!=(CAPABILITY,)
            or (scoped_properties(requirements[0]) if scoped else [p.to_dict() for p in profile.required_properties])
               !=([FENCE] if scoped else deployment['spec']['obligations']['requiredProperties'])):
        raise ValueError('L3_FENCE_REPLAY_RECEIPT_OR_REQUIREMENT_CHANGED')
    require_json_match(deployment,detail.get('fenceDeployment'),'L3_FENCE_REPORTED_DEPLOYMENT_MISMATCH')
    from .l3_fence_spec import parse_samples
    rebuilt={}
    for side in ('source','target'):
        observed=detail['platformReports'][side];e=observed['evidence'];trace=Path(e['rawTracePath']);cmdpath=trace.with_name('execute.command.json')
        if digest(trace)!=e['rawTraceDigest'] or digest(cmdpath)!=e['commandRecordDigest']:raise ValueError('L3_FENCE_RAW_CAPTURE_CHANGED')
        cmd=json.loads(cmdpath.read_text());binary=deployment['sides'][side]['executionArtifact']['artifactPath'];region=deployment['sides'][side]['region']
        if cmd['command']!=command(backend,side,binary,region,trace,e['token']) or cmd['returnCode']!=0 or cmd['timedOut'] is not False or cmd['stderr']:raise ValueError('L3_FENCE_LAUNCHED_EXECUTION_MISMATCH')
        paths=parse_capture(trace.read_text(),e['token'],'riscv64' if side=='source' else 'x86_64',region,len(deployment['samplePlan']['inputs']))
        rows=parse_samples(cmd['stdout'],e['token'],deployment['samplePlan'])
        rebuilt[side]=report(side,backend,deployment,paths,rows,e)
        require_json_match(rebuilt[side],observed,'L3_FENCE_OBSERVATION_REPLAY_MISMATCH')
    expected = ({'executionMechanism': mechanism_comparison(rebuilt, deployment['spec'])}
                if scoped else comparison(rebuilt, deployment['spec']))
    require_json_match(expected,detail['comparison'],'L3_FENCE_COMPARISON_REPLAY_MISMATCH')
    return contract


def build_route(config, *, provider_config=None, direct_scoped=False):
    fields={'schemaVersion','sourcePath','targetPath','reportPath','backendPath','backendDigest','cacheModel','workDirectory','sampleCount','timeoutSeconds','clang'}
    if not isinstance(config,dict) or set(config)!=fields or config['schemaVersion']!=SCHEMA or config['cacheModel'] is not None or config['sampleCount'] is not None:raise ValueError('L3_FENCE_ROUTE_CONFIGURATION_INVALID')
    def validate(**kwargs):
        stage='prerequisites'
        scoped = direct_scoped or provider_config is not None
        try:
            provider_contract = None
            if scoped and kwargs.get('l3_intent_issue'):
                raise ValueError('L3_MECHANISM_INTENT_EVIDENCE_UNAVAILABLE: ' + kwargs['l3_intent_issue'])
            if provider_config is not None:
                if kwargs.get('l3_scope_policy') != POLICY:
                    raise ValueError('L3_MECHANISM_REQUIRES_SCOPED_POLICY')
                if digest(provider_config['contractPath']) != provider_config['contractDigest']:
                    raise ValueError('L3_MECHANISM_CONTRACT_CHANGED')
                provider_contract = load_mechanism(provider_config['contractPath'])
            if kwargs['validation_plan'].profile is not ValidationProfile.MICROARCH:raise ValueError('L3_FENCE_MICROARCH_PROFILE_REQUIRED')
            prior=kwargs['prior_layer_results']
            if len(prior)!=3 or tuple(p.level.value for p in prior)!=('L0','L1','L2') or any(p.status is not ValidationStatus.VERIFIED for p in prior):raise ValueError('L3_FENCE_PRIOR_LAYER_REQUIRED')
            if digest(config['backendPath'])!=config['backendDigest']:raise ValueError('L3_FENCE_BACKEND_CHANGED')
            backend=backend_validate(config['backendPath']);source=kwargs['source_program_artifact'];target=kwargs['target_program_artifact'];artifact=kwargs['translation_artifact']
            manifest=parse_l3_requirement_manifest(kwargs['l3_requirement_manifest']);reqs=[r for r in manifest.requirements if r['fragmentId']==artifact.fragment_id]
            if len(reqs)!=1 or reqs[0]['eligibilityStatus']!='eligible':raise ValueError('L3_FENCE_REQUIREMENT_INELIGIBLE:'+json.dumps(reqs))
            req = reqs[0]
            if scoped:
                if direct_scoped:
                    provider_contract = derive_mechanism(req, artifact)
                l2_scope = interface_prerequisites(prior, artifact, req, kwargs.get('l3_attempt_binding'))
                if (scoped_properties(req) != [FENCE] or provider_contract.fragment_id != artifact.fragment_id
                        or provider_contract.requirement_identity != req['requirementIdentity']
                        or provider_contract.experiment_id != kwargs['validation_plan'].experiment_contract_id):
                    raise ValueError('L3_MECHANISM_REQUIREMENT_MISMATCH')
                for side in ('source', 'target'):
                    if (provider_config is not None and provider_config[side + 'Command']
                            != [backend[side + 'Executor'], *backend[side + 'RunnerArguments']]):
                        raise ValueError('L3_MECHANISM_RUNNER_MISMATCH')
            else:
                l2_scope=json.loads(prior[2].detail)['claimScope']
                if l2_scope!='architectural':raise ValueError('L3_FENCE_ARCHITECTURAL_PREREQUISITE_REQUIRED')
            data = json.loads(Path(config['reportPath']).read_text())
            findings = [row for row in data['findings'] if row['fragment']['id'] == artifact.fragment_id]
            if len(findings) != 1:
                raise ValueError('L3_FENCE_FRAGMENT_BINDING_REQUIRED')
            from .l3_intent_ingress import validate_receipt
            profile=validate_receipt(findings[0],artifact,config['sourcePath'],config['reportPath'])
            work=Path(config['workDirectory']).resolve();work.mkdir(parents=True,exist_ok=False);stage='deployment'
            deployment=deploy(config['sourcePath'],config['targetPath'],config['reportPath'],findings[0],backend,source,target,work/'deployment',config['clang'])
            if (profile.observation_boundary_identity!=deployment['spec']['specIdentity'] or profile.observation_boundary_kind!='compiler-fence-region'
                    or tuple(profile.source_capabilities)!=(CAPABILITY,) or tuple(profile.target_capabilities)!=(CAPABILITY,)
                    or (scoped_properties(req) if scoped else [p.to_dict() for p in profile.required_properties])
                       !=([FENCE] if scoped else deployment['spec']['obligations']['requiredProperties'])
                    or req['requiredProperties']!=[p.to_dict() for p in profile.required_properties]
                    or req['profileIdentity']!=profile.profile_identity or req['proofIdentity']!=artifact.proof_identity or req['approvedTargetRelationIdentity']!=artifact.effect_relation_set_identity):raise ValueError('L3_FENCE_PROFILE_OR_ARTIFACT_MISMATCH')
            body={'schemaVersion':CONTRACT,'backendPath':config['backendPath'],'backendDigest':config['backendDigest'],
                  'requirement':req,'deployment':deployment,'fencePolicy':'executed-fence-and-approved-ordering-contract.v1','limitations':sorted(LIMITS)}
            contract=dict(body,contractIdentity=identity(body));contract_path=save(work/'fence-contract.json',contract)
            context=kwargs['l3_execution_context'];context.validate(source,target);bindings={s:context.request_binding(s) for s in ('source','target')};reports={};stage='capture'
            for side in ('source','target'):
                item=deployment['sides'][side]
                observed,stdout,evidence=capture(backend,side,item['executionArtifact']['artifactPath'],item['region'],work/side,len(deployment['samplePlan']['inputs']),config['timeoutSeconds'])
                from .l3_fence_spec import parse_samples
                reports[side]=report(side,backend,deployment,observed,parse_samples(stdout,evidence['token'],deployment['samplePlan']),evidence)
            fragment,cmp=dimensions(contract,reports,bindings,artifact,source,target,prior,l2_scope,provider_contract)
            detail={'fenceDeployment':deployment,'contractPath':str(contract_path),'contractDigest':digest(contract_path),
                    'platformReports':reports,'executionBindings':bindings,'fragmentResult':fragment,'comparison':cmp,
                    'propertyObligations':deployment['spec']['obligations'],'physicalMicroarchitectureClaimed':False}
            detail['reasonCodes']=sorted({r for c in cmp.values() for r in c['reasonCodes']})
            stage='independent_replay'
            if scoped:
                detail['providerContractIdentity'] = provider_contract.identity
                verify_scoped(detail,provider_contract,artifact,source,target,prior)
            else:
                replay(detail,source,target,artifact)
            save(work/'observation-result.json',detail)
            return ValidationLayerResult(ValidationLevel.L3,ValidationStatus(fragment['status']),identity(detail),json.dumps(detail,sort_keys=True))
        except (OSError,ValueError,KeyError,TypeError,subprocess.TimeoutExpired) as exc:
            return ValidationLayerResult(ValidationLevel.L3,ValidationStatus.INCONCLUSIVE,detail=json.dumps({'reasonCodes':[str(exc)],'failureStage':'l3-fence-'+stage,'evidenceProductionDisposition':'not_complete'}))
    return validate


def audit_prerequisites(evaluation):
    from .l3_audit_prerequisites import check
    check(evaluation,'L3_FENCE',single_fragment=True)


def audit_result(evaluation, *, scoped=False, fragment_id=None):
    """Audit verified AND counterexample results; never promote a failed result."""
    from .translation_validation import program_artifact_from_dict,translation_artifact_from_dict
    from types import SimpleNamespace
    if scoped and fragment_id is not None:
        from .l3_audit_prerequisites import check
        check(dict(evaluation, attempts=[a for a in evaluation['attempts'] if a['fragmentId'] == fragment_id]),
              'L3_FENCE', single_fragment=True)
    else:
        audit_prerequisites(evaluation)
    source=program_artifact_from_dict(evaluation['sourceProgramArtifact']);target=program_artifact_from_dict(evaluation['targetProgramArtifact'])
    requirements=parse_l3_requirement_manifest(evaluation['translationEvaluationLink']['l3Requirements']).requirements
    attempts=evaluation['attempts']
    if scoped and fragment_id is not None:
        requirements = [row for row in requirements if row['fragmentId'] == fragment_id]
        attempts = [row for row in attempts if row['fragmentId'] == fragment_id]
    if len(requirements)!=1 or len(attempts)!=1 or requirements[0]['eligibilityStatus']!='eligible':raise ValueError('L3_FENCE_AUDIT_SINGLE_ELIGIBLE_FRAGMENT_REQUIRED')
    attempt=attempts[0];artifact=translation_artifact_from_dict(attempt['translationArtifact']);layers=attempt['validation']['layers']
    if [l['level'] for l in layers]!=['L0','L1','L2','L3'] or any(l['status']!='verified' for l in layers[:3]):raise ValueError('L3_FENCE_AUDIT_PRIOR_LAYERS_REQUIRED')
    detail=layers[3]['detail'];detail=json.loads(detail) if isinstance(detail,str) else detail
    evidence_identity = layers[3]['evidenceIdentity']
    if 'providerDetail' in detail:
        outer = detail
        detail = json.loads(outer['providerDetail'])
        if scoped and layers[3]['status'] == 'verified':
            from .l3_intent_requirements import _hash
            evidence_identity = outer['providerEvidenceIdentity']
            expected = _hash({'executionIdentity': outer['executionIdentity'],
                              'providerEvidenceIdentity': evidence_identity})
            if layers[3]['evidenceIdentity'] != expected:
                raise ValueError('L3_MECHANISM_AUDIT_PROVIDER_IDENTITY_MISMATCH')
    contract = replay(detail,source,target,artifact,scoped=True) if scoped else replay(detail,source,target,artifact)
    req = requirements[0]
    if contract['requirement']!=req or (artifact.fragment_id,artifact.proof_identity,artifact.effect_relation_set_identity)!=(req['fragmentId'],req['proofIdentity'],req['approvedTargetRelationIdentity']):raise ValueError('L3_FENCE_AUDIT_REQUIREMENT_CHANGED')
    bindings=detail['executionBindings']
    for side,program in (('source',source),('target',target)):
        expected={'artifactId':program.artifact_id,'artifactPath':str(Path(program.artifact_path).resolve()),'artifactDigest':program.artifact_digest,'buildIdentity':program.build_identity}
        b=bindings[side]
        if b['schemaVersion']!='riscv2x86.l3-observer-execution-binding.v1' or b['side']!=side or b['program']!=expected or digest(program.artifact_path)!=program.artifact_digest:raise ValueError('L3_FENCE_AUDIT_EXECUTION_BINDING_MISMATCH')
    if not bindings['source']['invocationId'] or bindings['source']['invocationId']!=bindings['target']['invocationId']:raise ValueError('L3_FENCE_AUDIT_INVOCATION_MISMATCH')
    context=identity({'schemaVersion':'riscv2x86.l3-execution-context.v1','invocationId':bindings['source']['invocationId'],'source':bindings['source']['program'],'target':bindings['target']['program']})
    if any(b['contextIdentity']!=context for b in bindings.values()):raise ValueError('L3_FENCE_AUDIT_CONTEXT_MISMATCH')
    provider_contract = None
    if scoped:
        prior = tuple(ValidationLayerResult(ValidationLevel(row['level']), ValidationStatus(row['status']),
                         row['evidenceIdentity'], row['detail']) for row in layers[:3])
        l2_scope = interface_prerequisites(prior, artifact, req,
            (attempt['attemptArtifactId'], evaluation['candidateManifestId']))
        provider_contract = derive_mechanism(req, artifact)
        if detail.get('providerContractIdentity') != provider_contract.identity:
            raise ValueError('L3_MECHANISM_AUDIT_CONTRACT_MISMATCH')
    else:
        prior = [SimpleNamespace(evidence_identity=row['evidenceIdentity']) for row in layers[:3]]
        l2_scope = json.loads(layers[2]['detail'])['claimScope']
    expected,cmp=dimensions(contract,detail['platformReports'],bindings,artifact,source,target,prior,l2_scope,provider_contract)
    require_json_match(expected,detail['fragmentResult'],'L3_FENCE_AUDIT_RESULT_REPLAY_MISMATCH')
    require_json_match(cmp,detail['comparison'],'L3_FENCE_AUDIT_RESULT_REPLAY_MISMATCH')
    if (l2_scope!=(INTERFACE_SCOPE if scoped else 'architectural') or expected!=detail['fragmentResult'] or cmp!=detail['comparison']
            or detail.get('physicalMicroarchitectureClaimed') is not False
            or detail.get('reasonCodes')!=sorted({r for c in cmp.values() for r in c['reasonCodes']})
            or detail['propertyObligations']!=contract['deployment']['spec']['obligations'] or evidence_identity!=identity(detail)):
        raise ValueError('L3_FENCE_AUDIT_RESULT_REPLAY_MISMATCH')
    validate_fragment_against_requirement(expected,req,source_report=detail['platformReports']['source'],target_report=detail['platformReports']['target'])
    status=expected['status']
    if (fragment_id is None and evaluation['status']!=status) or attempt['status']!=status or layers[3]['status']!=status or attempt['validation']['status']!=status:raise ValueError('L3_FENCE_AUDIT_REPORTED_STATUS_MISMATCH')
    return {'status':status,'independentResultAuditComplete':True,'productionAcceptanceComplete':status=='verified',
            'fragmentId':req['fragmentId'],'resultIdentity':expected['resultIdentity'],'comparison':cmp,
            'physicalMicroarchitectureClaimed':False,'claimScope':expected['claimScope']}
