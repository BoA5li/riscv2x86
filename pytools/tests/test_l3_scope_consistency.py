"""Scope boundaries for existing evidence; no new observation providers."""
import json
import pytest
from riscv2x86_py import l3_local_dispatch as dispatch
from riscv2x86_py.closed_program_intent import checked_scope
from riscv2x86_py.l3_local_sync_evidence import retry_coverage


@pytest.mark.parametrize('scope,prop', [
    ('bounded_closed_program_fence','ordinary-memory.executed-fence'),
    ('bounded_immutable_instruction_stream','immutable-local-fetch.executed-marker')])
@pytest.mark.parametrize('change',['none','swap','identity','unknown','extra'])
def test_closed_scope(scope,prop,change):
    row = dict(fragmentId='a',requirementIdentity='r',eligibilityStatus='eligible',
               requiredProperties=[dict(propertyId=prop,dimension='execution_mechanism',unit='program')])
    result = dict(fragmentId='a',requirementIdentity='r',status='verified',claimScope=scope)
    if change=='none':
        assert checked_scope(row,result)==scope
        return
    if change=='swap':
        result['claimScope'], = set(dispatch.BOUNDED)-{scope}
    if change=='identity': result['requirementIdentity']='stale'
    if change=='unknown': result['claimScope']='architectural_intent'
    if change=='extra': row['requiredProperties']*=2
    with pytest.raises(ValueError,match='scope-property'):
        checked_scope(row,result)


@pytest.mark.parametrize('field',['boundedSystemIntentVerified','diagnosticVerified','error','boundedSystemEvidence'])
def test_local_claims_cannot_absorb_other_evidence(field):
    c=dict(counts=dict(intentClassification=1,eligibility=1,attempted=1,completeExecution=1,
                       architecturalIntentVerified=1,notRun=0,inconclusive=0),
           recognizedFragmentCount=1,eligibilityCounts=dict(eligible=1),
           requiredPropertyCounts={dispatch.ACCESS[0]:1},uninvokedPropertyCounts={},
           providerInvocationCounts={'explicit':1})
    members=[('eligible',[dispatch.ACCESS])]
    dispatch.coverage(c,members,True)
    if field.endswith('Verified'): c['counts'][field]=1
    else: c[field]={}
    with pytest.raises(ValueError,match='coverage'):
        dispatch.coverage(c,members,True)


@pytest.mark.parametrize('change',['none','first-only','scope','equality','false-positive','counts','side'])
def test_retry_observations_are_side_specific(tmp_path,monkeypatch,change):
    from riscv2x86_py import l3_production_acceptance as acceptance
    source=tmp_path/'probe.c'
    samples={'source':[1,1], 'target':[1,3]}
    if change=='first-only': samples['target']=[1,1]
    stats={side:retry_coverage(values) for side,values in samples.items()}
    control=dict(coverageScope='observed-paths-only',retryCountEqualityClaimed=False,retryCoverage=stats)
    reports={side:dict(facts=dict(attempts=[dict(attempts=n) for n in ns])) for side,ns in samples.items()}
    if change=='scope': control['coverageScope']='all'
    if change=='equality': control['retryCountEqualityClaimed']=True
    if change=='false-positive': stats['source']['failurePathObserved']=True
    if change=='counts': stats['source']['retryEvents']=False
    if change=='side': del stats['target']
    detail=dict(contract=dict(kind='local-lrsc'),comparison={dispatch.TRANSFER[0]:control},platformReports=reports)
    result=dict(attempts=[dict(fragmentId=str(source)+':2:1',validation=dict(
        layers=[dict(level='L3',detail=json.dumps(detail))]))])
    monkeypatch.setattr(acceptance,'audit_evaluation',lambda _:dict(status='verified',programExecutionUnitCount=1))
    if change in ('none','first-only'):
        routes=dispatch.actual(source,result)
        assert routes=={'2:1':'local-lrsc'}
        assert routes.retry_observations['2:1']==control
        assert stats['source']['failurePathObserved'] is False
        assert stats['target']['retryEvents']==(2 if change=='none' else 0)
    else:
        with pytest.raises(ValueError,match='retry'):
            dispatch.actual(source,result)
