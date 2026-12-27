"""Mixed local pilot: one public invocation, no per-case backend choices."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
from phase454_l3 import check, read
from phase465_validate import GROUPS


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for opt in ('frontend','backends','projection','rmw','output-parent'):
        p.add_argument('--'+opt,type=Path,required=True)
    args = p.parse_args()
    out = Path(tempfile.mkdtemp(prefix='phase467e-',dir=args.output_parent.resolve()))
    print('OUT='+str(out),flush=True)
    inp = out/'input'
    inp.mkdir()
    expected = {}
    for group,(_,counts) in GROUPS.items():
        root = getattr(args,group)
        for n,count in counts.items():
            key = 'case_%03d'%n
            source = (root/(group+'-discovery')/'input'/(key+'.c')).read_bytes()
            check(source==(root/group/'input'/(key+'.c')).read_bytes(),'source drift '+key)
            check(key not in expected,'duplicate input')
            (inp/(key+'.c')).write_bytes(source)
            expected[key] = (group,count)
    cmd = [sys.executable,'-u','-m','riscv2x86_py.automatic_batch_cli','auto-local',
           '--input',str(inp),'--output-directory',str(out/'auto'),'--closed-program',
           '--frontend',str(args.frontend.resolve()),'--backends',str(args.backends.resolve()),
           '--jobs','1','--timeout-seconds','600']
    rc = subprocess.run(cmd).returncode
    print('DISPATCH_EXIT_CODE=',rc,flush=True)
    path = out/'auto/summary.json'
    if not path.exists():
        return rc or 3
    summary = read(path)
    for key,case in summary['cases'].items():
        print(key,case['status'],case.get('routes'),case.get('error'),case.get('reasons'))
    if rc:
        return rc
    check(summary['allPassed'] and not summary['planOnly'] and not summary['errors'],'dispatch failed')
    check(expected.keys()==summary['cases'].keys(),'membership drift')
    for key,(group,count) in expected.items():
        rec = summary['cases'][key]
        check(rec['status']=='verified' and rec['profile']==group and len(rec['routes'])==count,key)
    check(summary['verifiedRoutes']=={'projection':5,'local-atomic':2,'local-lrsc':3},'routes')
    check(summary['verifiedProperties']=={'memory.fragment-access':10,
          'control.fragment-events':3,'synchronization.fragment-events':5},'properties')
    check(sum(len(r['members']) for r in summary['cases'].values())==15,'classification')
    print('MIXED LOCAL PILOT PASS')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
