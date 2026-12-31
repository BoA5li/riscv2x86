"""Diagnostic comparisons on pinned sources. Never link, execute or accept a seed."""
import argparse
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from phase467l_evidence import bounded, check, read, corpus
from phase467_step7 import sha
from phase467r_paper import Q, partition
import phase467q_campaign as q

COMMON = ['-std=gnu11','-march=rv64gc','-mabi=lp64d']
STRICT = ['-std=gnu11','-O0','-Wall','-Wextra','-Werror','-march=rv64gc','-mabi=lp64d']
CR = re.compile(r'"[+=]?cr"\s*\(')


def classify(rc, stderr, artifact):
    if rc < 0:
        return 'signal'
    if rc == 0:
        return 'ok' if artifact else 'invalid_output'
    if re.search(r"error:.*constraint.*['\u2018][+=]?cr['\u2019]",stderr):
        return 'cr_rejected'
    return 'other_error'


def rv64(path):
    if not path.is_file():
        return False
    h = path.read_bytes()[:20]
    return len(h)==20 and h[:6]==b'\x7fELF\x02\x01' and h[16:20]==b'\x01\x00\xf3\x00'


def invoke(cmd, artifact, obj=False):
    cmd = list(map(str,cmd))
    check(not artifact.exists(),'stale artifact')
    try:
        p = subprocess.run(cmd,capture_output=True,text=True,errors='replace',timeout=90,
                           env=dict(os.environ,LC_ALL='C'))
        ok = rv64(artifact) if obj else artifact.is_file() and artifact.stat().st_size>0
        return dict(cmd=cmd,rc=p.returncode,status=classify(p.returncode,p.stderr,ok),
                    stderr=p.stderr[:4000])
    except (OSError,subprocess.TimeoutExpired) as exc:
        return dict(cmd=cmd,status='tool_error',error=str(exc)[:500])


@contextmanager
def compat(enabled):
    key='RISCV2X86_RVC_COMPAT'
    old=os.environ.get(key)
    os.environ[key]='1' if enabled else '0'
    try:
        yield
    finally:
        if old is None:
            os.environ.pop(key,None)
        else:
            os.environ[key]=old


def inspect(src,front,flags,folder,enabled,lines):
    from riscv2x86_py.rvc_interface import analysis_view, restore
    folder.mkdir()
    raw=folder/'raw_report.json'
    data=src.read_bytes()
    result={}
    try:
        with compat(enabled),analysis_view(src,True) as (extra,state):
            if enabled:
                check(state and sorted(s['line'] for s in state[3].values())==lines,
                      'unmatched constraint sites')
            result=invoke([front,'--analysis-only','-o',folder/'dummy','--src-root',
                           src.parent,'--report-json',raw,src,'--',*flags,*extra],raw)
            if result['status']=='ok':
                check(isinstance(read(raw)['findings'],list),'bad frontend report')
                if enabled:
                    restore(raw,state,data)
                    restored=[r for r in read(raw)['findings'] if r.get('rvcInspection')]
                    check(len(restored)==len(lines),'missing restored evidence')
                    result['status']='restored'
    except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as exc:
        result.update(status='inspection_error',error=str(exc)[:800])
    return result


def compare(src,front,failure,build,clang,lines):
    historical=failure['diagnostics']['command']
    flags=historical[historical.index('--')+1:]
    check(Path(historical[0]).resolve()==front and historical[historical.index('--')-1]==str(src),
          'historical frontend/source mismatch')
    check(len(flags)==5 and flags[0]=='--target=riscv64-linux-gnu' and
          flags[1].startswith('--sysroot=') and flags[2:]==COMMON,'unexpected inspection flags')
    check(failure['failureStage']=='frontend_execution' and lines,'unexpected failure')
    gcc=shutil.which('riscv64-linux-gnu-gcc')
    check(gcc and clang,'tool missing')
    with TemporaryDirectory() as t:
        work=Path(t)
        tests={}
        for label,cc,opts in [('gccStrict',gcc,STRICT),('gccO2',gcc,COMMON+['-O2']),
                              ('clangO2',clang,flags+['-O2'])]:
            obj=work/(label+'.o')
            tests[label]=invoke([cc,*opts,'-c',src,'-o',obj],obj,True)
        for enabled,name in enumerate(('default','compat')):
            tests[name]=inspect(src,front,flags,work/name,enabled,lines)
    return dict(tests=tests,archivedFrontend=historical,
                strictMatchesRequest=build==['riscv64-linux-gnu-gcc',*STRICT,'-c',
                                             '${SOURCE_PATH}','-o','${OUTPUT}'])


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('m','k','report'):
        ap.add_argument('--'+name,required=True,type=Path)
    ap.add_argument('--clang',default='clang')
    a=ap.parse_args()
    from phase467h_prerequisites import audit
    from riscv2x86_py.l3_intent_requirements import parse_l3_requirement_manifest
    check(q.p.revision()==Q,'use original Q checkout')
    m=a.m.resolve(strict=True)
    fresh=m/'fresh'
    ms=read(m/'summary.json')
    front=Path(ms['frontend']).resolve(strict=True)
    check(sha(front)==ms['frontendDigest'],'frontend changed')
    programs=corpus.corpus()
    h,details=audit(fresh,fresh/'discovery',programs,parse_l3_requirement_manifest)
    check(h['batchIdentity']==ms['batchIdentity'],'discovery changed')
    groups=partition(read(fresh/'cases.json'),bounded(a.k.resolve(strict=True),programs),
                     read(m/'details.json')['queues'])
    tools={}
    clang=shutil.which(a.clang)
    for cc in (shutil.which('riscv64-linux-gnu-gcc'),clang):
        check(cc,'missing compiler')
        tools[cc]=dict(version=subprocess.check_output([cc,'--version'],text=True).splitlines()[0],
                       digest=sha(Path(cc)))
    check(clang!=shutil.which('riscv64-linux-gnu-gcc'),'distinct compilers required')
    with TemporaryDirectory() as tmp:
        src=Path(tmp)/'smoke.c'
        src.write_text('unsigned long sample(unsigned long x){return x+1;}')
        for cc in tools:
            obj=src.with_suffix('.o')
            flags=(['--target=riscv64-linux-gnu'] if cc==clang else [])+COMMON
            probe=invoke([cc,*flags,'-c',src,'-o',obj],obj,True)
            check(probe['status']=='ok',str(probe))
            obj.unlink()
    a.report.mkdir(parents=True,exist_ok=False)
    cases={}
    special={}
    matrix=Counter()
    total=0
    for key,g in sorted(groups.items()):
        if g!='prerequisite':
            continue
        rec=details[key]
        src=fresh/'input'/(key+'.c')
        req=read(fresh/'discovery/batch/cases'/key/'evaluation-request.json')
        data,rows=programs[key]
        build=req.get('sourceBuild',{}).get('command',[])
        cmd=req['translationCommand']
        info=dict(source=sha(src),build=build,translation=cmd,reasons=rec['reasons'])
        if 'preflight' in rec:
            lines=sorted(int(loc.split(':')[0]) for loc,row in rows.items() if CR.search(row['context']))
            total+=len(lines)
            info.update(compare(src,front,rec['preflight'],build,clang,lines),lines=lines)
            statuses=' '.join(x['status'] for x in info['tests'].values())
            matrix[statuses]+=1
            print(key,statuses,flush=True)
        else:
            codes=set(rec['reasons'])
            special[key]=dict(ops=[r['ops'] for r in rows.values()],
                options=[v for v in cmd if v.startswith(('--csr','--privileged','--project-build'))],
                profileRequired='CSR_ARCHITECTURE_PROFILE_REQUIRED' in codes,
                inconsistent='phase6b.source-model-inconsistent' in codes,
                unmodelled='phase6b.unmodelled-semantics' in codes)
        check(src.read_bytes()==data,key+' source drift')
        cases[key]=info
        corpus.save(a.report/(key+'.json'),info)
    check(q.p.revision()==Q and sha(front)==ms['frontendDigest'],'revision or frontend drift')
    summary=dict(commit=Q,batch=h['batchIdentity'],compilers=tools,
        programs=len(cases),frontendPrograms=sum(matrix.values()),constraintSites=total,
        strictMatchesRequest=sum(x.get('strictMatchesRequest',False) for x in cases.values()),
        examples={label:next((dict(case=k,detail=out.get('error') or out.get('stderr','')[:450])
            for k,x in cases.items() if 'tests' in x for out in [x['tests'][label]]
            if out['status'] not in ('ok','restored')),None)
            for label in ('gccStrict','gccO2','clangO2','default','compat')},
        order='gccStrict gccO2 clangO2 default compat',matrix=matrix,other=special,
        diagnosticOnly=True,semanticApproval=False)
    corpus.save(a.report/'summary.json',summary)
    print(json.dumps(summary,indent=2))


if __name__=='__main__':
    main()
