"""L1 tests runtime results; function/program proofs remain separate scopes."""
import json
from pathlib import Path
from copy import deepcopy
from types import SimpleNamespace
import pytest
from riscv2x86_py import native_project_evaluation as project
from riscv2x86_py import native_original_evaluation as original
from riscv2x86_py import program_l1_execution as execution
from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.l1_process_assessment import POLICY, assess
from riscv2x86_py.translation_validation import ValidationLevel
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured
from .test_phase226_l1_execution import finite_pair
from .test_native_project_campaign import campaign
from .test_native_project_diagnostic import diagnostic


@pytest.fixture
def finite_run(toy_project,monkeypatch):
    root,_,spec,programs=toy_project
    from riscv2x86_py import native_experiment_driver as driver
    from riscv2x86_py import program_machine_inventory as inventory
    from riscv2x86_py import native_l1_function_proofs as proofs
    from riscv2x86_py import program_validation_obligations as obligations
    execute=driver.command
    monkeypatch.setattr(driver,'command',lambda argv,*args:
        execute(argv[3:] if argv[:2]==['/usr/bin/env','-L'] else argv,*args))
    def forbidden(*args,**kwargs):raise AssertionError('Out-of-scope proof must not run in finite L1')
    monkeypatch.setattr(inventory,'acquire',forbidden)
    monkeypatch.setattr(proofs,'acquire',forbidden)
    monkeypatch.setattr(obligations,'project_assessment',forbidden)
    config={'specPath':str(root/'project.json'),'workDirectory':str(root/'l1'),
            'level':'L1','l1Policy':POLICY}
    layer=project.factory(config)(level=ValidationLevel.L1,source_program_artifact=programs['source'],
                                  target_program_artifact=programs['target'])
    return root,spec,programs,config,layer


def test_real_finite_execution_passes_without_program_or_function_proofs(finite_run):
    root,spec,programs,config,layer=finite_run
    assert layer.status.value=='verified'
    detail=json.loads(layer.detail);value=detail['obligationAssessment']
    assert value['policy']==POLICY and value['obligations']==[]
    assert value['l1ReasonCodes']==[] and not value['programEquivalenceProved']
    assert detail['machineInventory'] is None
    assert 'l1FunctionProofs' not in detail['projectEvidence']
    assert not (root/'l1/machine-inventory.json').exists()
    assert not (root/'l1/l1-function-proofs.json').exists()
    timings=d.read(root/'l1/phase-timings.json')
    assert timings['machineInventorySeconds']==timings['functionProofSeconds']==0
    assert execution.check(root/'l1/l1-execution.json')['finiteComparison']['status']=='verified'


def readback(run):
    root,spec,programs,config,layer=run
    payload={'attempts':[{'attemptArtifactId':'one','validation':{'layers':[{
        'level':'L1','status':layer.status.value,'evidenceIdentity':layer.evidence_identity,
        'detail':layer.detail}]}}],**{side+'ProgramArtifact':{
            'artifact_id':p.artifact_id,'artifact_path':p.artifact_path,'artifact_kind':p.artifact_kind,
            'artifact_digest':p.artifact_digest} for side,p in programs.items()}}
    request=SimpleNamespace(runtime_registry_template={'validators':{'L1':{'type':'original-captured-project','config':config}}})
    return payload,request,root


def test_finite_readback_uses_execution_and_rejects_resealed_false_status(finite_run):
    payload,request,root=readback(finite_run)
    original.check_project_machine_inventory(payload,request,root)
    layer=payload['attempts'][0]['validation']['layers'][0]
    layer['status']='inconclusive'
    with pytest.raises(ValueError,match='ASSESSMENT_REDERIVATION_MISMATCH'):
        original.check_project_machine_inventory(payload,request,root)


def test_target_crash_is_failed_while_both_invalid_or_timeout_are_unavailable():
    spec,obs=finite_pair();obs['cases'][0]['targetReturnCode']=-11
    result=execution.assess(spec,obs)
    assert result['status']=='failed' and result['counterexamples']
    obs['cases'][0]['sourceReturnCode']=-11
    assert execution.assess(spec,obs)['status']=='inconclusive'
    obs['cases'][0].update(sourceReturnCode=0,targetReturnCode=124,targetFailureReason='TIMEOUT')
    assert execution.assess(spec,obs)['status']=='inconclusive'


def test_declared_rejected_input_exit_code_is_compared_normally():
    spec,obs=finite_pair();spec['cases'][0]['expectedExitCodes']=[2]
    obs['cases'][0].update(sourceReturnCode=2,targetReturnCode=2)
    result=execution.assess(spec,obs)
    assert result['status']=='verified'
    obs['cases'][0]['targetReturnCode']=0
    assert execution.assess(spec,obs)['status']=='failed'


def test_correspondence_is_finite_only_and_no_state_coverage_is_invented():
    spec,obs=finite_pair();value=assess({'finiteComparison':execution.assess(spec,obs)})
    assert value['l1Status']=='verified'
    assert value['canonicalInstructionCoverageVerified'] is False
    assert value['programEquivalenceProved'] is False
    assert value['additionalStateObservation']=='only-values-exposed-by-the-declared-test-entry'


def test_finite_corpus_diagnostic_does_not_schedule_machine_proofs(diagnostic):
    _,old,_,_=diagnostic
    from riscv2x86_py import native_project_diagnostic as diag
    plan=diag.make_plan(old['basePlan'],old['caseIndices'],machine_inventory=False)
    assert diag.validate_plan(plan)==plan
    assert 'machine-inventory' not in diag.graph(plan)
    assert set(diag.graph(old))==set(diag.graph(plan))|{'machine-inventory'}


def test_original_candidate_real_cross_isa_execution_on_shared_random_and_boundary_inputs(tmp_path):
    """A real compiler/QEMU integration check, not symbolic equivalence."""
    import random,shutil,subprocess
    from .test_native_integer_translation import planned
    from riscv2x86_py import native_project_translation as translation
    rv=shutil.which('riscv64-linux-gnu-gcc');cc=shutil.which('gcc');qemu=shutil.which('qemu-riscv64')
    if not all((rv,cc,qemu)):pytest.skip('real RV compiler, native compiler and QEMU required')
    raw,_,edit=planned();candidate=translation.preserve_edits(raw,[edit])
    main=b'''
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
int main(int argc,char **argv){
  if(argc!=3){fputs("arguments required\\n",stderr);return 2;}
  char *p,*q;errno=0;
  unsigned long a=strtoul(argv[1],&p,10),b=strtoul(argv[2],&q,10);
  if(errno||*p||*q){fputs("invalid argument\\n",stderr);return 2;}
  printf("%lu\\n",entry(a,b));return 0;
}
'''
    binaries={}
    for side,compiler,data in (('source',rv,raw),('target',cc,candidate)):
        source=tmp_path/(side+'.c');binary=tmp_path/side;source.write_bytes(data+main)
        subprocess.run([compiler,'-O2','-static',str(source),'-o',str(binary)],check=True,capture_output=True)
        binaries[side]=binary
    rng=random.Random(233)
    pairs=[(0,0),(1,1),((1<<64)-1,(1<<64)-1),(1<<63,1<<63)]
    pairs.extend((rng.getrandbits(64),rng.getrandbits(64)) for _ in range(16))
    for a,b in pairs:
        args=[str(a),str(b)]
        source=subprocess.run([qemu,str(binaries['source']),*args],capture_output=True,timeout=10)
        target=subprocess.run([str(binaries['target']),*args],capture_output=True,timeout=10)
        assert (source.returncode,source.stdout,source.stderr)==(target.returncode,target.stdout,target.stderr)
        assert source.returncode==0 and int(source.stdout)==(a*b)>>64
    for args in ([],['bad','7']):
        source=subprocess.run([qemu,str(binaries['source']),*args],capture_output=True,timeout=10)
        target=subprocess.run([str(binaries['target']),*args],capture_output=True,timeout=10)
        assert (source.returncode,source.stdout,source.stderr)==(target.returncode,target.stdout,target.stderr)
        assert source.returncode==2


def test_replanned_finite_configuration_preserves_no_inventory_policy(diagnostic):
    root,old,_,_=diagnostic
    from riscv2x86_py import native_project_diagnostic as diag
    from riscv2x86_py import native_project_campaign as campaigns
    plan=diag.make_plan(old['basePlan'],old['caseIndices'],machine_inventory=False)
    file=root/'finite-selector.json';project.write(file,plan)
    mode,fresh,_=campaigns.replan_configuration(file)
    assert mode=='diagnostic' and fresh['machineInventory'] is False
    assert 'machine-inventory' not in diag.graph(fresh)
