"""Phase467 G1/G2 local runner. Run from the clean repository root."""
import tempfile
import argparse, collections, fcntl, hashlib, json, os, re, shutil, subprocess, sys, time
from pathlib import Path
from itertools import product

def check(ok,msg):
    if not ok: raise SystemExit(str(msg))
def read(p): return json.loads(p.read_text())
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def save(p,x):
    t=p.with_suffix('.tmp')
    t.write_text(json.dumps(x,indent=2,sort_keys=True))
    t.replace(p)

def batches(c):
    buckets=collections.defaultdict(list)
    for k,r in sorted(c.items()):
        check(re.fullmatch('case_[0-9]+',k),k)
        op,=r['observedMnemonics']
        buckets[op].append(k)
        check(r['route']==('local-atomic' if op.startswith('amo') else 'control'),k)
    ops=list(product(('amomin','amomax','amominu','amomaxu'),('w','d')))
    suffix=['','.aq','.rl','.aqrl']
    controls=['blt','bge','bltu','bgeu']
    check(len(c)==84 and all(len(buckets[o+'.'+w+s])==2 for o,w in ops for s in suffix)
          and all(len(buckets[o])==5 for o in controls),'unexpected mnemonic matrix')
    waves=[[buckets[o+'.'+w+suffix[(i+j)%4]][j//4] for i,(o,w) in enumerate(ops)] for j in range(8)]
    blocks=[waves[0]+[buckets[o][0] for o in controls]]
    rest=sum((waves[j]+[buckets[o][j] for o in controls] if j<5 else waves[j] for j in range(1,8)),[])
    blocks += [rest[i:i+12] for i in range(0,len(rest),12)]
    check(len(blocks)==7 and sorted(sum(blocks,[]))==sorted(c),'membership')
    return blocks

def audit(s,keys,c,folder):
    check(s['planOnly'] is False and s['allPassed'] is True and not s['errors'],str(s.get('statusCounts')))
    check(s['statusCounts']=={'verified':len(keys)} and len(s['cases'])==len(keys),'counts')
    check(s['aggregateCoverage'] and set(s['aggregateCoverage'].values())=={'verified'},'aggregate')
    seen=set()
    for r in s['cases'].values():
        p=Path(r['source']).resolve()
        k=p.stem
        check(k in keys and p==folder/(k+'.c') and k not in seen,k)
        check(r['status']=='verified' and list(r['routes'].values())==[c[k]['route']],k)
        check(sha(p)==c[k]['sha256']==r['sourceDigest'].removeprefix('sha256:'),k)
        seen.add(k)
    check(seen==set(keys),'coverage')

def grouped(c):
    """Preserve the selected pilot, then chunk each route independently."""
    blocks = batches(c)
    rest = sum(blocks[1:], [])
    groups = []
    for route in ('control', 'local-atomic'):
        first = [k for k in blocks[0] if c[k]['route'] == route]
        more = [k for k in rest if c[k]['route'] == route]
        groups.append((route, 1, first))
        for i in range(0, len(more), 12):
            groups.append((route, 2+i//12, more[i:i+12]))
    check(sorted(k for _,_,keys in groups for k in keys) == sorted(c), 'group coverage')
    return groups


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('phase',choices=['plan','pilot','continue','audit'])
    ap.add_argument('--jobs',type=int,choices=range(1,5),default=2)
    ap.add_argument('--closed-program',action='store_true',help='private ordinary WB memory, trusted libc, no async observers')
    ap.add_argument('--reserve-gib',type=float,default=6)
    ap.add_argument('--run',type=Path,required=True,help='Calibrated run directory under step7')
    ap.add_argument('--route', choices=['control','local-atomic','all'], default='all')
    ap.add_argument('--retry',action='store_true',help='Retain failed attempt and create a fresh one')
    a=ap.parse_args()
    check(a.reserve_gib >= 0, 'negative disk reserve')
    repo=Path.cwd()
    run=a.run.resolve(strict=True)
    manifest=run.parent/'03-target-manifest.json'
    c=read(manifest)['cases']
    groups=[g for g in grouped(c) if a.route in ('all',g[0]) and (a.phase!='pilot' or g[1]==1)]
    for route,i,keys in groups:
        print(route,i,','.join(keys),flush=True)
    if a.phase=='plan': return
    check(a.phase=='audit' or a.closed_program,'Confirm closed-program scope before running')
    head=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    check(Path(__file__).resolve()==repo/'experiment/phase467_step7.py','run tracked script from repository root')
    out=run/'groups'/head
    out.mkdir(exist_ok=True,parents=True)
    lock=(out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    front=Path(os.environ['RISCV2X86_TEST_FRONTEND']).resolve(strict=True)
    check(front.is_file() and os.access(front,os.X_OK),'frontend')
    back=run/'backends'
    def pins(route):
        check(subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()==head,'commit drift')
        subprocess.run(['git','diff','--quiet','HEAD','--','pytools','experiment/*.py','runtime','catalog'],check=True)
        tag=[head,str(front),sha(front),sha(manifest)]
        for name in (['control'] if route=='control' else ['control','atomic']):
            p=(back/name/'backend.json').resolve(strict=True)
            tag.extend([str(p),read(p)['backendIdentity'],sha(p)])
        return tag

    env=dict(os.environ,PYTHONPATH=str(repo/'pytools')+':'+str(repo),PYTHONDONTWRITEBYTECODE='1')
    for k,r in c.items():
        p=Path(r['input'])
        check(p.name==k+'.c' and sha(p)==r['sha256'],'source drift '+k)
    # Keep validation in the production backend modules. Do not reuse a
    # historical calibration based on its schema or file name alone.
    sys.path.insert(0,str(repo/'pytools'))
    from riscv2x86_py import l3_control_backend
    l3_control_backend.validate((back/'control/backend.json').resolve(strict=True))
    if any(route=='local-atomic' for route,_,_ in groups):
        from riscv2x86_py import l3_atomic_backend
        l3_atomic_backend.validate((back/'atomic/backend.json').resolve(strict=True))
    results=[]
    tags={route:pins(route) for route in sorted({g[0] for g in groups})}
    for route,i,keys in groups:
        tag=tags[route]
        check(pins(route)==tag,'dependency drift')
        group=out/f'{route}-{i:02}'
        receipt=group/'accepted.json'
        if not receipt.exists():
            check(a.phase!='audit' and (i!=1 or a.phase=='pilot'),f'missing acceptance: {group}')
            check(not group.exists() or a.retry,f'Inspect {group} and use --retry to retain failed outputs')
            free=shutil.disk_usage(out).free/2**30
            need=max([x['gib'] for x in results] or [1])*2
            check(free>need+a.reserve_gib,f'Low disk {free:.2f} GiB')
            group.mkdir(exist_ok=True)
            d=Path(tempfile.mkdtemp(prefix='attempt-',dir=group))
            src=d/'input'
            src.mkdir()
            for k in keys:
                p=Path(c[k]['input'])
                shutil.copyfile(p,src/p.name)
                check(sha(src/p.name)==c[k]['sha256'],k)
            cmd=[sys.executable,'-u','-c','from riscv2x86_py.l3_local_dispatch import main; raise SystemExit(main())',
                 '--input',str(src),'--frontend',str(front),'--backends',str(back),
                 '--output-directory',str(d/'result'),'--jobs',str(a.jobs),'--closed-program','--timeout-seconds','600']
            save(d/'invocation.json',dict(cmd=cmd,pins=tag,keys=keys))
            t=time.monotonic()
            print('START',route,i,time.ctime(),d,flush=True)
            with (d/'dispatch.log').open('w') as f:
                rc=subprocess.run(cmd,env=env,stdout=f,stderr=subprocess.STDOUT).returncode
            sec=round(time.monotonic()-t,1)
            size=int(subprocess.check_output(['du','-sk',str(d)]).split()[0])/2**20
            print('END',route,i,rc,sec,'seconds',round(size,3),'GiB',flush=True)
            summary=d/'result/summary.json'
            check(rc==0 and summary.is_file(),d/'dispatch.log')
            audit(read(summary),keys,c,src)
            check(pins(route)==tag,'dependency drift')
            save(receipt,dict(attempt=d.name,pins=tag,keys=keys,summary=sha(summary),seconds=sec,gib=size,jobs=a.jobs))
        r=read(receipt)
        d=(group/r['attempt']).resolve(strict=True)
        check(d.parent==group and d.name.startswith('attempt-'),'attempt path drift')
        summary=d/'result/summary.json'
        check(r['pins']==tag and r['keys']==keys and r['summary']==sha(summary),'receipt drift')
        audit(read(summary),keys,c,d/'input')
        results.append(r)
        print('ACCEPTED',route,i,len(keys),flush=True)
    count=sum(len(r['keys']) for r in results)
    for route,tag in tags.items():
        check(pins(route)==tag,'dependency drift')
    name='combined' if a.route=='all' and a.phase!='pilot' else a.route+'-'+a.phase
    save(out/(name+'.json'),dict(batches=results,verified=count))
    print('Verified',count,'of',len(c),'across independent groups')
if __name__=='__main__': main()
