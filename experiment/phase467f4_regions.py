"""Focused F4 A/B pilot. Case names are used only as the acceptance oracle."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

from phase454_l3 import CORPUS, check, read

PROBES = {
    'read_object': b'''unsigned long read_value(const unsigned long *p) {
    unsigned long r;
    __asm__ volatile ("ld %0, 0(%1)" : "=r"(r) : "r"(p) : "memory");
    return r;
}
''',
    'write_object': b'''unsigned long write_value(unsigned long *p, unsigned long value) {
    __asm__ volatile ("sd %1, 0(%0)" : : "r"(p), "r"(value) : "memory");
    return p[0];
}
''',
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('frontend','backends','output-parent'):
        parser.add_argument('--'+name, required=True, type=Path)
    parser.add_argument('--plan-only',action='store_true')
    parser.add_argument('--jobs', type=int, default=1)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error('--jobs must be positive')
    out = Path(tempfile.mkdtemp(prefix='phase467f4-',dir=args.output_parent.resolve()))
    print('OUT='+str(out),flush=True)
    inp = out/'input'
    inp.mkdir()
    corpus = Path('experiment/corpus/rv64-semantic-corpus-400.zip')
    check(hashlib.sha256(corpus.read_bytes()).hexdigest()==CORPUS,'corpus changed')
    with zipfile.ZipFile(corpus) as archive:
        for key in ('case_013','case_037'):
            name, = [n for n in archive.namelist() if Path(n).name==key+'.c']
            (inp/(key+'.c')).write_bytes(archive.read(name))
    for key,data in PROBES.items():
        (inp/(key+'.c')).write_bytes(data)
    cmd = [sys.executable,'-u','-m','riscv2x86_py.automatic_batch_cli','auto-local',
           '--input',str(inp),'--output-directory',str(out/'auto'),'--closed-program',
           '--frontend',str(args.frontend.resolve()),'--backends',str(args.backends.resolve()),
           '--jobs',str(args.jobs),'--timeout-seconds','600']
    if args.plan_only:
        cmd.append('--plan-only')
    rc = subprocess.run(cmd).returncode
    print('DISPATCH_EXIT_CODE=',rc)
    for path in sorted((out/'auto').glob('*/batch/batch-evaluation.json')):
        print('Batch',path)
        for row in read(path)['cases']:
            print(row['caseId'],row['status'],row.get('programValidationLevels'),row.get('reasonCodes'))
            if row['status']!='verified':
                result = read(path.parent/row['resultPath'])
                for a in result.get('attempts',[]):
                    for layer in (a.get('validation') or {}).get('layers',[]):
                        if layer.get('status')!='verified':
                            print(layer['level'],str(layer.get('detail'))[:900])
    path = out/'auto/summary.json'
    if not path.is_file():
        return rc or 3
    report=read(path)
    print(json.dumps(report,indent=2))
    if rc:
        return rc
    oracle={'case_013':'control','case_037':'control','read_object':'memory','write_object':'memory'}
    check(report['cases'].keys()==oracle.keys(),'case membership')
    for key,kind in oracle.items():
        row=report['cases'][key]
        check(list(row['routes'].values())==[kind] and row['profile']==kind,key+' route')
        check(row['status']==('planned' if args.plan_only else 'verified'),key+' status')
    if args.plan_only:
        check(not report['allPassed'] and not report['verifiedRoutes'],'premature acceptance')
        print('REGION PLAN PASS')
    else:
        check(report['allPassed'] and not report['unverifiedDeclaredProperties']
              and report['verifiedRoutes']=={'memory':2,'control':2}
              and report['verifiedProperties']=={'memory.fragment-access':2,'control.fragment-events':2}
              and report['additionalChecks']=={'memory.fragment-access':2}
              and report['aggregateCoverage']==dict.fromkeys(['discovery','memory','control'],'verified'),
              'region evidence incomplete')
        print('REGION PILOT PASS')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
