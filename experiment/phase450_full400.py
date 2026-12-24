"""Phase449 full-corpus retest against Phase436. Run from the Phase450 worktree root."""
import argparse, csv, hashlib, json, os, shutil, subprocess, sys, tempfile, time, zipfile
from pathlib import Path
from collections import Counter

parent=Path('/root/src/poc_trans/path_b')
old=parent/'riscv2x86-phase436/experiment/results/phase436-full400-zC9KCi'
frontend=parent/'riscv2x86-phase436/build-phase436-FDiM69/riscv2x86'
work=Path.cwd()
corpus=work/'experiment/corpus/rv64-semantic-corpus-400.zip'
def check(ok,msg):
    if not ok: raise SystemExit(msg)
def read(p): return json.loads(p.read_bytes())
def digest(data): return hashlib.sha256(data).hexdigest()
def index(rows):
    d={r['caseId']:r for r in rows}
    check(len(rows)==len(d)==400,'Missing or duplicate case IDs')
    return d
def inventory(root):
    return read(root/'batch-inventory/automatic-inventory.json')
def compare_inputs(inv,files):
    rows=inv['programs']
    check(len(rows)==400 and {r['caseId']:r['sourceDigest'].removeprefix('sha256:') for r in rows}==files,'Inventory/source digest mismatch')
def compare(out,baseline,files):
    current=read(out/'batch/batch-evaluation.json')
    compare_inputs(inventory(out),files)
    before=index(baseline['cases']); after=index(current['cases'])
    check(set(before)==set(after)==set(files),'Case set mismatch')
    check(current['caseCount']==400 and Counter(r['status'] for r in after.values())==current['statusCounts'],'Status count mismatch')
    moves=Counter(); regress=[]; recovered=[]; lost=[]; remaining=[]; levels=Counter()
    with (out/'04-comparison.csv').open('w',newline='') as f:
        w=csv.writer(f);w.writerow(['case','old','new','oldLevels','newLevels','reasonCodes','sourceSHA256'])
        for name in sorted(after):
            a,b=before[name],after[name]
            x,y=a['status'],b['status']
            u,v=a['programValidationLevels'],b['programValidationLevels']
            moves[x+' -> '+y]+=1
            if x=='verified' and y!='verified':regress.append(name)
            if x!='verified' and y=='verified':recovered.append(name)
            for level in ('L0','L1','L2','L3'):
                levels[level+' '+u[level]+' -> '+v[level]]+=1
                if u[level]=='verified' and v[level]!='verified':lost.append([name,level,v[level]])
            reasons=b.get('reasonCodes',[])
            if y!='verified':remaining.append(dict(caseId=name,status=y,levels=v,reasons=reasons))
            w.writerow([name,x,y,json.dumps(u),json.dumps(v),' '.join(reasons),files[name]])
    summary=dict(batchIdentity=current['batchIdentity'],baselineIdentity=baseline['batchIdentity'],
        baseline=baseline['statusCounts'],current=current['statusCounts'],transitions=moves,
        levelTransitions=levels,levels=current.get('programValidationCounts'),regressions=regress,
        recovered=recovered,lostLevels=lost,reasons=current.get('reasonCodeCounts'),
        interface=current.get('l2CoverageDiagnostics',{}).get('interfaceCheckCounts'),
        environmentCases={r:after[r]['status'] for r in sorted(after) if 'case_140'<=r<='case_149'})
    for name,obj in [('03-summary.json',summary),('05-remaining.json',remaining)]:
        (out/name).write_text(json.dumps(obj,indent=2)+'\n')
    with (out/'06-remaining-analysis.log').open('w') as log:
        for status in sorted(current['statusCounts']):
            if status=='verified':continue
            group=[r['caseId'] for r in remaining if r['status']==status]
            print(status,len(group),*group,file=log)
        for layer in ('L2','L3'):
            for status in ('verified','failed','inconclusive','not_run'):
                group=sorted(k for k,r in after.items() if r['programValidationLevels'][layer]==status)
                print(layer,status,len(group),*group,file=log)
        print(json.dumps(current.get('l2CoverageDiagnostics',{}),indent=2),file=log)
    print(json.dumps(summary,indent=2))
    print('COMPARISON COMPLETE',out)
    return 3 if regress or lost else 0

def check_revision():
    base='fc2b97591779001ce2da748cbef516f68333ef58'
    def git(*args):
        return subprocess.check_output(['git',*args],text=True).strip()
    head=git('rev-parse','HEAD')
    if head!=base:
        check(git('merge-base',base,head)==base and
              git('diff','--name-only',base,head)=='experiment/phase450_full400.py',
              'Expected the Phase450 script-only commit based on Phase449')
    check(not git('diff','HEAD','--','*.py','*.c','*.h','*.S'),'Tracked code differs from HEAD')
    return head

def historical_flags(root,inv,override=None):
    # The automatic CLI only forwards --closed-program to eligible entries.
    # Their final L3 validators are selected after translation.
    routes=set()
    closed_ids=[]
    seen=set()
    for desc in (root/'batch-inventory/cases').rglob('riscv2x86-evaluation.json'):
        data=read(desc)
        case=data['caseId']
        check(case not in seen,f'Duplicate descriptor: {case}')
        seen.add(case)
        req=data['request']
        command=req['translationCommand']
        if '--closed-program' in command:closed_ids.append(case)
        l3=req['runtimeRegistryTemplate']['validators'].get('L3')
        if l3 is not None:check(l3.get('type'),'Missing L3 type')
        config=(l3 or {}).get('config',{})
        routes.add(((l3 or {}).get('type'),config.get('backendDigest'),config.get('backendPath'),
                    '--allow-functional-fallbacks' in command))
    check(len(seen)==400 and seen=={p['caseId'] for p in inv['programs']},'Historical descriptor set mismatch')
    check(len(routes)==1,f'Mixed historical backend configurations: {routes}')
    route,expected,path,fallback=routes.pop()
    obs=inv.get('l3ObservationEnvironment')
    flags=[]
    if route is None:
        check(not obs and not override and not expected and not path,
              'Explicit backend conflicts with historical automatic selection')
        route='automatic'
    else:
        check(route in ('l3-executed-mechanism','l3-fence-trace-route'),f'Unexpected L3 route: {route}')
        backend=(obs or {}).get('backendPath') or path
        fence=override or (Path(backend) if backend else None)
        check(fence and fence.is_file(),f'Provide original fence backend with --fence PATH: {backend}')
        check(expected=='sha256:'+digest(fence.read_bytes()),'Fence manifest differs from Phase436')
        flags.extend(['--l3-fence-backend',str(fence.resolve())])
        if route=='l3-executed-mechanism':flags.append('--l3-scoped-fence')
    if fallback:flags.append('--allow-functional-fallbacks')
    if closed_ids:flags.append('--closed-program')
    return flags,route,expected,sorted(closed_ids)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--run',action='store_true')
    ap.add_argument('--jobs',type=int,default=2)
    ap.add_argument('--fence',type=Path)
    ap.add_argument('--compare',type=Path)
    args=ap.parse_args()
    baseline=read(old/'batch/batch-evaluation.json')
    check(baseline['batchIdentity']=='sha256:5ff00685f669406a3854bffca178c83e5966e960424bebcfb78d17554e310ced','Unexpected baseline')
    inv=inventory(old)
    check(digest(corpus.read_bytes())=='aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e','Corpus changed')
    with zipfile.ZipFile(corpus) as z:
        data={f'case_{i:03d}':z.read(f'rv64-semantic-corpus-400/seeds/case_{i:03d}.c') for i in range(1,401)}
    files={k:digest(v) for k,v in data.items()}
    compare_inputs(inv,files)
    if args.compare:return compare(args.compare,baseline,files)
    head=check_revision()
    check(os.access(frontend,os.X_OK) and digest(frontend.read_bytes())=='9c8f5455d68fbbc35c5f377abd74778fbd4606dda22db3e4fcfae21d80ed96eb','Frontend mismatch')
    for tool in ['clang','gcc','riscv64-linux-gnu-gcc','qemu-riscv64','qemu-x86_64']:
        print(tool,shutil.which(tool),subprocess.check_output([tool,'--version'],text=True).splitlines()[0])
    flags,route,fence_digest,closed_ids=historical_flags(old,inv,args.fence)
    print('Historical closed-program count',len(closed_ids))
    print('Commit',head,'Matched inputs',len(files),'L3 route',route,'Flags',flags,'Free GiB',round(shutil.disk_usage(work).free/2**30,2))
    check(args.jobs>0,'jobs must be positive')
    if not args.run:print('PREFLIGHT PASS');return 0
    root=work/'experiment/results';root.mkdir(parents=True,exist_ok=True)
    out=Path(tempfile.mkdtemp(dir=root,prefix='phase450-full400-'))
    print('OUT='+str(out),flush=True)
    inp=out/'input';inp.mkdir()
    for name,content in data.items():(inp/(name+'.c')).write_bytes(content)
    cmd=[sys.executable,'-u','-m','riscv2x86_py.automatic_batch_cli','--input',str(inp),'--frontend',str(frontend),'--output-directory',str(out/'batch'),'--jobs',str(args.jobs),'--timeout-seconds','600',*flags]
    (out/'01-command.json').write_text(json.dumps(dict(commit=head,argv=cmd,baseline=baseline['batchIdentity'],fenceDigest=fence_digest,closedProgramCases=closed_ids),indent=2))
    start=time.monotonic()
    with (out/'02-batch.log').open('w') as log:
        rc=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT).returncode
    print('BATCH_EXIT_CODE',rc,'ELAPSED_SECONDS',round(time.monotonic()-start))
    print((out/'02-batch.log').read_text(errors='replace')[-1800:])
    check(rc in (0,1) and (out/'batch/batch-evaluation.json').is_file(),'Batch incomplete. Inspect 02-batch.log')
    return compare(out,baseline,files)
if __name__=='__main__':sys.exit(main())
