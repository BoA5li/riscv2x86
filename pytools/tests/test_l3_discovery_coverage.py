from types import SimpleNamespace as NS
import pytest
from riscv2x86_py import l3_local_dispatch as d, l3_discovery, translation_validation, l2_semantic_profile
from .test_l3_discovery import facts, shape, request, _hash


@pytest.mark.parametrize('fault', ['none','hidden','extra','relation','proof','duplicate','missing','program','order'])
def test_replay_every_member_before_routing(monkeypatch, fault):
    monkeypatch.setattr(l3_discovery,'analyze',facts)
    monkeypatch.setattr(l2_semantic_profile,'profile_from_finding',shape)
    monkeypatch.setattr(translation_validation,'translation_artifact_from_dict',lambda row:NS(**row))
    items=request('memory','register','sequence')['candidates']
    findings={}
    attempts=[]
    reqs=[]
    for item in items:
        finding=item['finding']
        fid=finding['fragment']['id']
        findings[fid]=finding
        artifact=dict(item['translationArtifact'],fragment_id=fid)
        attempts.append(dict(findingId=fid,fragmentId=fid,translationArtifact=artifact))
        ob, props=l3_discovery._classify(item)
        reqs.append(dict(fragmentId=fid,findingId=fid,proofIdentity=_hash(fid),
            programId=ob['programId'],requiredProperties=props,
            intentKind='composite' if props else 'none',
            eligibilityStatus='eligible' if props else 'not_applicable',
            approvedTargetRelationIdentity=_hash('relation') if props else ''))
    if fault=='hidden':
        reqs[-1].update(intentKind='none',eligibilityStatus='not_applicable',
                        requiredProperties=[],approvedTargetRelationIdentity='')
    if fault=='extra': reqs[1].update(requiredProperties=reqs[0]['requiredProperties'],eligibilityStatus='eligible')
    if fault=='relation': attempts[1]['translationArtifact']['effect_relation_set_identity']='other'
    if fault=='proof': reqs[1]['proofIdentity']='other'
    if fault=='duplicate': attempts.append(attempts[0])
    if fault=='missing': attempts.pop()
    if fault=='program': reqs[1]['programId']='other'
    if fault=='order': reqs[-1]['requiredProperties'].pop()
    def run():
        return d.replay_demand(dict(attempts=attempts),reqs,findings,[])
    if fault=='none':
        assert run().keys()==findings.keys()
    else:
        with pytest.raises(ValueError,match='L3_DISCOVERY'):
            run()


@pytest.mark.parametrize('failure',['none','joint','discovery'])
def test_separate_replayed_from_accepted(failure):
    mem,sync=d.ACCESS[0],d.SYNC[0]
    records=dict(j=dict(status='verified',routes={'x':'joint'},demand={mem:2}),
                 f=dict(status='verified',profile='fence',routes={'y':'fence'},demand={mem:1,sync:1}),
                 b=dict(status='bounded_verified',claimScope='bounded_closed_program_fence',demand={'bounded':1}),
                 p=dict(status='planned',demand={mem:1}),u=dict(status='blocked'))
    groups=dict.fromkeys(['joint','discovery','fence'],'verified')
    groups[failure]='rejected'
    ledger=d.acceptance_ledger(records,groups)
    assert ledger['unknownDemandCases']==['u']
    assert ledger['declared']=={mem:4,sync:1,'bounded':1}
    if failure=='discovery':
        assert ledger['pending']==ledger['declared'] and not ledger['accepted']
    else:
        assert ledger['pending']=={mem:3 if failure=='joint' else 1}
        assert ledger['fenceAnchors']=={mem:1}
        assert ledger['bounded']=={'bounded_closed_program_fence':{'bounded':1}}
        assert ledger['accepted']==({sync:1} if failure=='joint' else {mem:2,sync:1})
