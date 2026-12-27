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
