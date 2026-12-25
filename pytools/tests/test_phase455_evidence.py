import runpy
from pathlib import Path
from types import SimpleNamespace as NS
import pytest

tools = runpy.run_path(str(Path(__file__).resolve().parents[2]/'experiment/phase455_evidence.py'))


def sample():
    f = dict(fragment=dict(id='f'), approvalArtifact={})
    a = NS(fragment_id='f', finding_id='id', effect_relation_set_identity='', l2_authority_complete=False)
    out = NS(fragment_id='f', proof_identity='proof', effect_relation_set_identity='')
    req = dict(findingId='id', fragmentId='f', eligibilityStatus='inconclusive',
               reasonCodes=['l3.intent.effect-relation-required'], requiredProperties=[])
    return f,a,out,req


def test_preserves_unapproved_gap():
    row = tools['observe'](*sample())
    assert row['stage']=='sidecar-absent' and row['proofIdentity']=='proof'
    assert row['classification']=='inconclusive' and row['required']==[]


@pytest.mark.parametrize('mutation', ['binding','archive','refusal'])
def test_contradictory_evidence(mutation):
    f,a,out,req = sample()
    if mutation=='binding':
        req['findingId']='foreign'
    else:
        out.effect_relation_set_identity='relation'
        if mutation=='refusal':
            a.effect_relation_set_identity='relation'
    with pytest.raises(ValueError, match=mutation):
        tools['observe'](f,a,out,req)


def test_positive_signals_do_not_claim_absence():
    from riscv2x86_py.l2_semantic_profile import L2MemoryShape, L2ControlFlowShape
    p = NS(memory_shape=L2MemoryShape(True,False,True,False,True),
           control_flow_shape=L2ControlFlowShape(True,False,False,False,False,0,True),
           ordering_shape=NS(complete=False), privileged_shape=NS(complete=False))
    assert tools['signals'](p)==['control.fragment-events','memory.fragment-access','synchronization.fragment-events']
    p.memory_shape = L2MemoryShape(True,False,True,False,False)
    assert tools['signals'](p)==['control.fragment-events']
