#!/usr/bin/env python3
"""Run real fence regions and independently audit the result."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from time import monotonic
from riscv2x86_py.l3_status import write_status_atomic, record_failure


def main():
    p=argparse.ArgumentParser();p.add_argument('--input',required=True);p.add_argument('--frontend',required=True);p.add_argument('--backend',required=True);p.add_argument('--output',required=True);p.add_argument('--timeout-seconds',type=int,default=240);p.add_argument('--l3-producer-timeout-seconds',type=int,default=120);p.add_argument('--scoped',action='store_true');a=p.parse_args()
    out=Path(a.output).resolve()
    if out.exists():print(json.dumps({'reasonCode':'L3_FENCE_OUTPUT_EXISTS','output':str(out)}));return 2
    out.mkdir(parents=True)
    status={'schemaVersion':'riscv2x86.fence-production-run.v1','currentStage':'input_validation','steps':[],
        'executionComplete':False,'independentResultAuditComplete':False,'productionAcceptanceComplete':False,
        'physicalMicroarchitectureClaimed':False,'blockers':[]}
    def write(): write_status_atomic(out/'run-status.json',status)
    try:
        write()
        from riscv2x86_py.l3_fence_backend import validate
        from riscv2x86_py.l3_trace_support import digest
        started = monotonic()
        validate(a.backend)
        status['backendValidationSeconds'] = monotonic() - started
        if a.timeout_seconds<=0:raise ValueError('L3_FENCE_TIMEOUT_INVALID')
        status.update(currentStage='normal_production',backendDigest=digest(a.backend),frontendDigest=digest(a.frontend));write()
        cmd=[sys.executable,'-m','riscv2x86_py.automatic_batch_cli','--input',str(Path(a.input).resolve()),'--frontend',str(Path(a.frontend).resolve()),'--output-directory',str(out/'batch'),'--jobs','1','--timeout-seconds',str(a.timeout_seconds),'--l3-producer-timeout-seconds',str(a.l3_producer_timeout_seconds),'--l3-fence-backend',str(Path(a.backend).resolve())]
        cmd.append('--l3-scoped-fence' if a.scoped else '--require-l3')
        started = monotonic()
        with (out/'batch.log').open('w') as log:r=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,check=False)
        status['steps'].append({'stage':'normal_production','command':cmd,'returnCode':r.returncode,
                                'wallSeconds':monotonic() - started});write()
        if not (out/'batch/batch-evaluation.json').is_file():
            status['normalProductionLogTail']=(out/'batch.log').read_text(errors='replace')[-12000:]
            raise ValueError('L3_FENCE_NORMAL_PRODUCTION_REPORT_MISSING:exit='+str(r.returncode))
        status['currentStage']='normal_production_result';write()
        from run_l3_memory_trace import batch_diagnostics
        batch=json.loads((out/'batch/batch-evaluation.json').read_text());cases=batch_diagnostics(out/'batch',batch);status['caseDiagnostics']=cases;write()
        from riscv2x86_py.l3_fence_route import audit_result
        from riscv2x86_py.l3_audit_prerequisites import batch as prepare_audit
        reports=[json.loads(Path(case['reportPath']).read_text()) for case in cases]
        if not a.scoped:
            prepare_audit(status,cases,reports,'L3_FENCE')
        status['currentStage']='independent_result_audit';write()
        audits = []
        gaps = []
        started = monotonic()
        for case, report in zip(cases, reports):
            if a.scoped:
                from riscv2x86_py.l3_production_acceptance import audit_evaluation
                try:
                    members = audit_evaluation(report, scoped_fences=True)['fragments']
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    gaps.append({'caseId': case['caseId'], 'reason': str(exc)})
                    continue
            else:
                members = [audit_result(report)]
            audits.extend(dict(item,caseId=case['caseId'],reportPath=case['reportPath']) for item in members)
        status['auditSeconds'] = monotonic() - started
        complete=bool(audits) and not gaps and all(x['independentResultAuditComplete'] for x in audits)
        accepted=complete and all(x['status']=='verified' for x in audits)
        if not gaps and ((accepted and r.returncode!=0) or (not accepted and r.returncode==0)):
            raise ValueError('L3_FENCE_BATCH_EXIT_STATUS_MISMATCH')
        status.update(currentStage='complete',executionComplete=complete,independentResultAuditComplete=complete,
            productionAcceptanceComplete=accepted,acceptance=audits)
        if any(row['status'] == 'failed' for row in audits):
            status['blockers'].append('L3_FENCE_PROPERTY_COUNTEREXAMPLE')
        if gaps:
            status['auditGaps'] = gaps
            status['blockers'].append('L3_FENCE_AUDIT_INCOMPLETE')
        write();print(json.dumps(status,ensure_ascii=False))
        return 0 if accepted else 2 if gaps else 1
    except (OSError,ValueError,KeyError,TypeError) as exc:
        status['blockers'].append(str(exc))
        record_failure(out/'run-status.json',status,exc,stage_key='currentStage',
                       completion_keys=('productionAcceptanceComplete',))
        print(json.dumps(status,ensure_ascii=False));return 2

if __name__=='__main__':raise SystemExit(main())
