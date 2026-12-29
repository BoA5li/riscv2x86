"""Phase467 G1/G2 local runner. Run from the pinned repository root."""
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

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('phase',choices=['plan','pilot','continue','audit'])
    ap.add_argument('--jobs',type=int,choices=range(1,5),default=2)
    ap.add_argument('--closed-program',action='store_true',help='private ordinary WB memory, trusted libc, no async observers')
    ap.add_argument('--reserve-gib',type=float,default=6)
    ap.add_argument('--run',type=Path,required=True,help='Existing calibrated run directory under step7')
    a=ap.parse_args()
    check(a.reserve_gib >= 0, 'negative disk reserve')
    repo=Path.cwd()
    run=a.run.resolve(strict=True)
    step=run.parent
    out=run/'dynamic84'
    c=read(step/'03-target-manifest.json')['cases']
    blocks=batches(c)
    for i,b in enumerate(blocks): print(i+1,','.join(b))
    if a.phase=='plan': return
    check(a.phase=='audit' or a.closed_program,'Confirm closed-program scope before running')
    out.mkdir(exist_ok=True)
    lock=(out/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    front=Path(os.environ['RISCV2X86_TEST_FRONTEND']).resolve(strict=True)
    check(front.is_file() and os.access(front,os.X_OK),'frontend')
    back=run/'backends'
    def pins():
        head=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
        base='ce0d10c35262228b709d8b66c7dfb38392821ee1'
        # Permit the runner-only commit without changing calibrated production code.
        subprocess.run(['git','merge-base','--is-ancestor',base,head],check=True)
        subprocess.run(['git','diff','--quiet',base,head,'--','.',':(exclude)experiment/phase467_step7.py'],check=True)
        check(Path(__file__).resolve()==repo/'experiment/phase467_step7.py','run the tracked script from repository root')
        subprocess.run(['git','diff','--quiet','HEAD','--','pytools','experiment/*.py','runtime','catalog'],check=True)
        tag=[head,str(front),sha(front),sha(step/'03-target-manifest.json')]
        for name,h in [('atomic','ee3ac4a62788e016e1e731591d2f28663dfb6eb8baf0f32f710fd35bd7016998'),('control','f37e68e5bb597bb521c663bce309542551d830d3d0c4560e75e4374d0c719d82')]:
            p=back/name/'backend.json'
            check(read(p)['backendIdentity']=='sha256:'+h,name)
            tag.append(sha(p))
        return tag
    tag=pins()
    env=dict(os.environ,PYTHONPATH=str(repo/'pytools')+':'+str(repo),PYTHONDONTWRITEBYTECODE='1')
    for k,r in c.items():
        p=Path(r['input'])
        check(p.name==k+'.c' and sha(p)==r['sha256'],'source drift '+k)
    results=[]
    for i,keys in enumerate(blocks,1):
        if i>1 and a.phase=='pilot': break
        d=out/f'batch-{i:02}'
        src=d/'input'
        summary=d/'result/summary.json'
        receipt=d/'accepted.json'
        if not receipt.exists():
            check(a.phase!='audit' and (i!=1 or a.phase=='pilot'),'missing accepted batch '+str(i))
            check(not d.exists(),f'Inspect incomplete batch {d} before retry. Preserve it under a different name.')
            free=shutil.disk_usage(out).free/2**30
            need=max([x['gib'] for x in results] or [1])*2
            check(free>need+a.reserve_gib,f'Low disk {free:.2f} GiB')
            src.mkdir(parents=True)
            for k in keys:
                p=Path(c[k]['input'])
                check(sha(p)==c[k]['sha256'],k)
                shutil.copyfile(p,src/p.name)
            cmd=[sys.executable,'-u','-c','from riscv2x86_py.l3_local_dispatch import main; raise SystemExit(main())',
                 '--input',str(src),'--frontend',str(front),'--backends',str(back),
                 '--output-directory',str(d/'result'),'--jobs',str(a.jobs),'--closed-program','--timeout-seconds','600']
            save(d/'invocation.json',dict(cmd=cmd,pins=tag,keys=keys))
            t=time.monotonic()
            print('START',i,time.ctime(),d,flush=True)
            with (d/'dispatch.log').open('w') as f:
                rc=subprocess.run(cmd,env=env,stdout=f,stderr=subprocess.STDOUT).returncode
            sec=round(time.monotonic()-t,1)
            size=int(subprocess.check_output(['du','-sk',str(d)]).split()[0])/2**20
            print('END',i,rc,sec,'seconds',round(size,3),'GiB',flush=True)
            check(rc==0 and summary.is_file(),d/'dispatch.log')
            audit(read(summary),keys,c,src)
            check(pins()==tag,'dependency drift')
            save(receipt,dict(pins=tag,keys=keys,summary=sha(summary),seconds=sec,gib=size,jobs=a.jobs))
        r=read(receipt)
        check(r['pins']==tag and r['keys']==keys and r['summary']==sha(summary),'receipt drift')
        audit(read(summary),keys,c,src)
        results.append(r)
        print('ACCEPTED',i,'remaining estimate (min)',round(sum(v['seconds'] for v in results)/i*(7-i)/60,1),flush=True)
    save(out/('pilot.json' if len(results)==1 else 'combined.json'),dict(batches=results,verified=12*len(results)))
    print('Verified',12*len(results),'of 84 across independent batches')
if __name__=='__main__': main()
