from pathlib import Path
import pytest


@pytest.fixture
def audit(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2]/'experiment'))
    import phase467d_audit
    return phase467d_audit


def test_split(audit):
    assert audit.profile(['projection']) == 'projection'
    assert audit.profile(['local-lrsc','local-atomic']) == 'rmw'
    for routes in ([], ['unknown'], ['projection','local-lrsc']):
        with pytest.raises(ValueError):
            audit.profile(routes)


def test_members(audit,tmp_path):
    source = tmp_path/'x.c'
    prop = dict(propertyId='memory.fragment-access',dimension='access_pattern',unit='fragment')
    r = dict(fragmentId=str(source)+':1',eligibilityStatus='eligible',requiredProperties=[prop])
    assert audit.inventory(source,[r])['1'][0]=='eligible'
    for rows in ([r,r],[dict(r,requiredProperties=[prop,prop])],[dict(r,fragmentId='foreign')],
                 [dict(r,eligibilityStatus='not_applicable')],[dict(r,eligibilityStatus='inconclusive')]):
        with pytest.raises(ValueError):
            audit.inventory(source,rows)


@pytest.mark.parametrize('done',[0,1])
def test_reconciliation(audit,done):
    members = [('eligible',[('memory','access','fragment')]),('not_applicable',[])]
    c = dict(counts=dict(intentClassification=2,eligibility=1,attempted=done,completeExecution=done,
                         architecturalIntentVerified=done,notRun=1-done,inconclusive=0),
             recognizedFragmentCount=2,eligibilityCounts=dict(eligible=1,not_applicable=1),
             requiredPropertyCounts=dict(memory=1),uninvokedPropertyCounts={} if done else dict(memory=1),
             providerInvocationCounts={'explicit':1} if done else {})
    audit.coverage(c,members,done)
    for change in (dict(providerInvocationCounts={'automatic':1}),dict(requiredPropertyCounts={}),
                   dict(counts=dict(c['counts'],attempted=True)),dict(coverageErrorCases=1)):
        with pytest.raises(ValueError):
            audit.coverage(dict(c,**change),members,done)


@pytest.mark.parametrize('fault', ['none','camel','digest','path','route','replay','aggregate','proof','relation','finding'])
def test_saved_pair(audit,tmp_path,monkeypatch,fault):
    """Exercise files, real artifact/manifest parsers and accounting, stub compiler and replay."""
    import json
    from types import SimpleNamespace as NS
    import phase465_validate
    from riscv2x86_py import evaluation, l3_intent_requirements as req, l3_discovery
    from riscv2x86_py import mechanism_route_checks, l3_production_acceptance

    def write(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))

    monkeypatch.setitem(phase465_validate.GROUPS,'projection',(('projection',),{1:1,2:1}))
    monkeypatch.setattr(evaluation,'evaluation_request_from_dict',lambda d: NS(
        source_root=d['root'],source_relative_path=d['name'],translated_report='report.json',
        source_build=NS(output_relative_path='nested/bin/program')))
    monkeypatch.setattr(req,'classify_l3_requirements',req.parse_l3_requirement_manifest)
    monkeypatch.setattr(mechanism_route_checks,'compiler_bound_findings',
        lambda src,report: ([dict(fragment=dict(id=str(src)+':1'))],dict(functions=[])))
    props = [dict(propertyId='memory.fragment-access',dimension='access_pattern',unit='fragment')]
    from riscv2x86_py import l2_semantic_profile
    from riscv2x86_py.validation_status import PreservationMode
    bindings = {}
    monkeypatch.setattr(l2_semantic_profile, 'profile_from_finding', lambda f: NS(
        pattern_kind=l2_semantic_profile.L2PatternKind.MEMORY_LOAD, memory_shape=NS(reads=True, writes=False, atomic=False)))
    monkeypatch.setattr(l3_discovery,'analyze',lambda f,functions: dict(
        fragmentId=f['fragment']['id'],logicalProjection={},requiredProperties=props,
        programId='program', proofIdentity=bindings[f['fragment']['id']],
        approvedTargetRelationIdentity=bindings[f['fragment']['id']]))
    monkeypatch.setattr(l3_production_acceptance,'audit_evaluation',lambda r: dict(
        status=r['status'],programExecutionUnitCount=1))

    for done,folder in enumerate(('projection-discovery','projection')):
        def counts(n):
            return dict(recognizedFragmentCount=n,eligibilityCounts=dict(eligible=n),
                requiredPropertyCounts={'memory.fragment-access':n},
                uninvokedPropertyCounts={} if done else {'memory.fragment-access':n},
                providerInvocationCounts={'explicit':n} if done else {},
                counts=dict(intentClassification=n,eligibility=n,attempted=n*done,
                    completeExecution=n*done,architecturalIntentVerified=n*done,
                    notRun=n*(1-done),inconclusive=0))
        root = tmp_path/folder
        batch = root/'batch'
        rows = []
        for i in (1,2):
            key = 'case_%03d'%i
            src = root/'input'/(key+'.c')
            write(src,i)
            case = batch/'cases'/key
            output = case/'work/nested/bin/program'
            write(output,i)
            write(case/'evaluation-request.json',dict(root=str(src.parent),name=src.name))
            fid = str(src)+':1'
            sha = audit.digest(output)
            artifact = dict(artifact_path=str(output),artifact_id='src',artifact_kind='elf',
                            artifact_digest=sha,build_identity=sha)
            r = dict(schemaVersion=req.REQUIREMENT_SCHEMA,fragmentId=fid,findingId='finding:0:'+fid,
                     programId='program',translationOutcome='emitted',profileIdentity=sha,
                     proofIdentity=sha,approvedTargetRelationIdentity=sha,intentKind='memory_access',
                     experimentClasses=['memory_access'],requiredProperties=props,
                     eligibilityStatus='eligible',disposition='not_run',reasonCodes=[])
            r['requirementIdentity'] = req._hash(r)
            m = dict(schemaVersion=req.MANIFEST_SCHEMA,requirements=[r])
            m['manifestIdentity'] = req._hash(m)
            write(case/'work/report.json',m)
            if i==1 and not done:
                if fault=='camel':
                    artifact['artifactPath'] = artifact.pop('artifact_path')
                if fault=='digest':
                    output.write_text('changed')
                if fault=='path':
                    artifact['artifact_path'] = str(src)
            kind = 'local-atomic' if i==1 and fault=='route' else 'projection'
            layer = dict(level='L3',detail=json.dumps(dict(contract=dict(kind=kind))))
            bindings[fid] = sha
            other = 'sha256:' + '0'*64
            translation = dict(fragment_id=fid, source_model_identity=sha,
                translation_plan_id='plan', constraint_id='constraint',
                proof_identity=other if i==1 and fault=='proof' else sha,
                preservation_mode=PreservationMode.FUNCTIONAL_EQUIVALENCE_ONLY.value,
                shell_facts_identity=sha, runtime_contract_id='', runtime_contract_version='',
                recipe_id='load', ignored_source_state=[], semantic_class='memory_access',
                target_route='projection', l2_authority_identity=sha, l2_authority_complete=True,
                effect_relation_set_identity=other if i==1 and fault=='relation' else sha,
                l2_semantic_profile_identity='', l2_pattern_kind='')
            result = dict(sourceProgramArtifact=artifact,translationEvaluationLink=dict(l3Requirements=m),
                          status='failed' if i==1 and fault=='replay' else 'verified',
                          attempts=[dict(fragmentId=fid,translationArtifact=translation,
                              findingId='foreign' if i==1 and fault=='finding' else r['findingId'],
                              validation=dict(layers=[layer]))])
            path = case/'evaluation-result.json'
            write(path,result)
            rows.append(dict(caseId=key,status='verified',resultPath=str(path.relative_to(batch)),
                             programValidationLevels=dict.fromkeys(['L0','L1','L2','L3'],'verified'),
                             l3Coverage=counts(1)))
        write(batch/'batch-evaluation.json',dict(caseCount=2,cases=rows,
              l3Coverage=counts(3 if done and fault=='aggregate' else 2)))
    summary = audit.run('projection',tmp_path,set())
    assert bool(summary['errors']) == (fault!='none')
    if fault in ('none','aggregate'):
        assert summary['cases']==2
        assert summary['aggregateCoverage']==('verified' if fault=='none' else 'failed')
    else:
        assert summary['replayedCases']==['case_002']
        assert summary['routes']=={'projection':1}
        assert summary['aggregateCoverage']=='not_checked'
        assert summary['errors']['case_001']['stage']=={
            'proof':'discovery.route','relation':'discovery.route','finding':'discovery.route',
            'route':'configured.route','replay':'configured.replay'
        }.get(fault,'discovery.artifact')


@pytest.mark.parametrize('failure', [False,True])
def test_exit_and_both_groups(audit,monkeypatch,capsys,failure):
    import json
    seen_groups = []
    def run(group,root,seen):
        seen_groups.append(group)
        return dict(errors={'first': 'bad'} if failure and group=='projection' else {})
    monkeypatch.setattr(audit,'run',run)
    assert audit.main(['--projection','a','--rmw','b']) == (3 if failure else 0)
    assert seen_groups == ['projection','rmw']
    summary = json.loads(capsys.readouterr().out)
    assert summary['replayPassed'] is not failure
    assert not summary['automaticExecutionTested'] and not summary['fullCorpusValidated']
