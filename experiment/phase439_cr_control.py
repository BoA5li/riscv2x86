"""Read-only Phase438 corpus control. No translation or source rewriting."""
import argparse, collections, hashlib, json, re, shutil, subprocess, zipfile
from pathlib import Path

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--corpus',type=Path,default=Path('experiment/corpus/rv64-semantic-corpus-400.zip'))
p.add_argument('--out',type=Path,required=True,help='fresh directory')
p.add_argument('--cc',help='RISC-V GCC executable; omit for inventory only')
p.add_argument('--objdump',help='matching RISC-V objdump')
a=p.parse_args()
def digest(data):
    return hashlib.sha256(data).hexdigest()
sha=digest(a.corpus.read_bytes())
if sha!='aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e':
    raise SystemExit('Unexpected corpus SHA256')
root=a.out.resolve()
root.mkdir(parents=True,exist_ok=False)
def save(name,data):
    (root/name).write_text(json.dumps(data,indent=2,ensure_ascii=False)+'\n')
rows=[]
counts=collections.Counter()
with zipfile.ZipFile(a.corpus) as z:
    for i in range(1,401):
        case=f'case_{i:03d}'
        data=z.read('rv64-semantic-corpus-400/seeds/'+case+'.c')
        sites=[]
        for n,line in enumerate(data.decode().splitlines(),1):
            ops=re.findall(r'"([+=&]*cr)"',line)
            if not ops: continue
            fn=re.search(r'\b(probe_\d+)\(',line)
            ins=re.search(r'"(c\.\w+)\s',line)
            if not fn or not ins: raise SystemExit(f'Review {case}:{n}')
            sites.append(dict(line=n,function=fn[1],instruction=ins[1],constraints=ops))
            counts.update(ops)
        if sites:
            (root/(case+'.c')).write_bytes(data)
            rows.append(dict(case=case,sha256=digest(data),sites=sites))
info=dict(corpusSHA256=sha,cases=len(rows),sites=sum(len(r['sites']) for r in rows),constraints=dict(counts))
save('inventory.json',dict(info,records=rows))
print(info,flush=True)
if (len(rows),info['sites'],dict(counts))!=(57,65,{'cr':57,'+cr':43,'=cr':6}):
    raise SystemExit('Inventory mismatch')
if not a.cc: raise SystemExit(0)
def tool(name):
    path=shutil.which(name)
    if not path: raise SystemExit('Tool unavailable: '+name)
    return str(Path(path).absolute())
cc=tool(a.cc)
def query(*cmd):
    return subprocess.check_output(cmd,text=True,timeout=30).strip()
if not query(cc,'-dumpmachine').startswith('riscv64'):
    raise SystemExit('Expected riscv64 compiler')
obj=tool(a.objdump or query(cc,'-print-prog-name=objdump'))
save('tools.json',dict(cc=cc,ccVersion=query(cc,'--version'),target=query(cc,'-dumpmachine'),
     assembler=query(cc,'-print-prog-name=as'),objdump=obj,objdumpVersion=query(obj,'--version')))
def run(cmd,base):
    try:
        r=subprocess.run(cmd,capture_output=True,timeout=90)
        (root/(base+'.stdout')).write_bytes(r.stdout)
        (root/(base+'.stderr')).write_bytes(r.stderr)
        return r.returncode
    except subprocess.TimeoutExpired:
        return 'timeout'
results=[]
for row in rows:
    name=row['case']
    src=root/(name+'.c')
    for opt in ['O2','O0','O3']:
        key=name+'-'+opt
        output=root/(key+'.o')
        cmd=[cc,'-std=gnu11','-'+opt,'-Wall','-Wextra','-Werror','-march=rv64gc','-mabi=lp64d','-c',str(src),'-o',str(output)]
        rc=run(cmd,key)
        record=dict(case=name,opt=opt,command=cmd,compileRC=rc,status='compile_review')
        if rc==0 and output.is_file():
            dis=run([obj,'-dr','-M','no-aliases',str(output)],key+'.dis')
            record.update(disassemblyRC=dis,objectSHA256=digest(output.read_bytes()),
                          status='object_and_disassembly' if dis==0 else 'disassembly_review')
        results.append(record)
        with (root/'runs.jsonl').open('a') as f: print(json.dumps(record),file=f)
summary=dict(info,byLevel={k:dict(collections.Counter(r['status'] for r in results if r['opt']==k)) for k in ['O0','O2','O3']},
    review=sorted({r['case'] for r in results if r['status']!='object_and_disassembly'}),
    scope='Compilation and disassembly only. No validity or translation verdict.')
save('summary.json',summary)
print(json.dumps(summary,indent=2))
