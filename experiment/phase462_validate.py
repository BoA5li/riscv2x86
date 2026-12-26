"""Run calibrated checks independently. Never convert diagnostics to batch coverage."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for field in ('base','pilot','frontend'):
        parser.add_argument('--'+field,required=True,type=Path)
    parser.add_argument('--clang',default='/usr/bin/clang-10')
    args=parser.parse_args()
    root=Path('experiment/results').resolve()
    root.mkdir(exist_ok=True,parents=True)
    out=Path(tempfile.mkdtemp(dir=root,prefix='phase462-validation-'))
    print('OUT='+str(out),flush=True)
    backends=out/'backends'
    control=backends/'control/backend.json'
    status={}
    def stage(key,script,*options):
        path=out/(key+'.log')
        cmd=[sys.executable,'-u','experiment/'+script+'.py',*map(str,options)]
        print('Starting',key,flush=True)
        with path.open('w') as stream:
            rc=subprocess.run(cmd,stdout=stream,stderr=subprocess.STDOUT).returncode
        status[key]=rc
        print(key,'exit',rc,flush=True)
        return rc==0
    prep=['--base',args.base.resolve(),'--output',backends]
    batch=['--frontend',args.frontend.resolve(),'--jobs','1']
    ready=stage('01-control-backend','phase462_backends',*prep,'--control-only')
    if ready:
        stage('02-control','phase460_control',*batch,'--control-backend',control)
        stage('03-projections','phase462_projections',args.pilot.resolve(),'--control-backend',control)
        if stage('04-rmw-backends','phase462_backends',*prep):
            stage('05-rmw','phase461_local_rmw',*batch,'--clang',args.clang,'--trace-backends',backends)
    passed=len(status)==5 and not any(status.values())
    summary=dict(exitCodes=status,allStagesPassed=passed,fullCorpusValidated=False,
                 scope='Control batch plus independent local and projected observations')
    (out/'summary.json').write_text(json.dumps(summary,indent=2))
    with (out/'merged.txt').open('w') as merged:
        print(json.dumps(summary,indent=2),file=merged)
        for key in status:
            data=(out/(key+'.log')).read_text(errors='replace')
            print('\n====',key,'====\n',data,file=merged)
            for line in data.splitlines():
                if not line.startswith('OUT='): continue
                folder=Path(line[4:]).resolve()
                if folder.parent!=root or not folder.name.startswith(('phase460-','phase461-','phase462-')):
                    continue
                for p in sorted(folder.rglob('*')):
                    if p.is_file() and (p.name in ('batch.log','summary.json') or p.name.endswith(('-region.txt','.err'))):
                        if p.stat().st_size:
                            print(p,p.read_text(errors='replace')[-4000:],file=merged)
        for p in sorted(backends.rglob('build-status.json')):
            print(p,p.read_text(errors='replace')[-3000:],file=merged)
    print('MERGED='+str(out/'merged.txt'),flush=True)
    return 0 if passed else 1


if __name__=='__main__':
    sys.exit(main())
