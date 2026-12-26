"""Run ordinary batch discovery, then optionally measure with pinned mechanisms."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

BASE = 'sha256:4271f6583b6212abdf18ca5e8fe92957cf8abe9a9ab4dcd2c8e7c3caccd08693'
CORPUS = 'aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e'
PILOT = (13,37,46,55,58,127,134,135,136,137,138,139,154,161,173,175,220,225,331)


def read(path):
    return json.loads(path.read_text())


def check(ok, message):
    if not ok:
        raise ValueError(message)


def rows(batch):
    result = {r['caseId']:r for r in batch['cases']}
    check(len(result)==len(batch['cases'])==batch['caseCount'], 'Duplicate/missing case')
    return result


def run(out, names, sources, args, selections=None):
    inp = out/'input'
    inp.mkdir(parents=True)
    for key in sorted(names):
        (inp/(key+'.c')).write_bytes(sources[key])
    command = [sys.executable,'-u','-m','riscv2x86_py.automatic_batch_cli','--input',str(inp),
               '--frontend',str(args.frontend.resolve()),'--output-directory',str(out/'batch'),
               '--timeout-seconds','600','--jobs',str(args.jobs)]
    if selections:
        command.extend(['--l3-mechanism-selections',str(selections.resolve())])
    else:
        command.append('--closed-program')
    (out/'command.json').write_text(json.dumps(command))
    with (out/'batch.log').open('w') as log:
        rc = subprocess.run(command,stdout=log,stderr=subprocess.STDOUT).returncode
    print(out,'batch exit',rc,flush=True)
    check(rc in (0,1), 'Orchestration failure: '+str(out/'batch.log'))
    batch=read(out/'batch/batch-evaluation.json')
    check(set(rows(batch))==names,'Batch membership changed')
    return batch


def demands(out, row):
    result=read(out/'batch'/row['resultPath'])
    link=result.get('translationEvaluationLink') or {}
    manifest=link.get('l3Requirements')
    if not manifest:
        return []
    from riscv2x86_py.l3_intent_requirements import parse_l3_requirement_manifest
    return list(parse_l3_requirement_manifest(manifest).requirements)


def preserves_demand(left, right, key, source, before, after):
    """Compare locations only across two copies of the same original input."""
    def index(root, items):
        path = (root/'input'/(key+'.c')).resolve()
        check(path.read_bytes()==source, 'Source changed: '+key)
        result = {}
        for x in items:
            prefix = str(path)+':'
            fid = x['fragmentId']
            check(fid.startswith(prefix), 'Foreign fragment: '+fid)
            loc = fid[len(prefix):]
            check(loc and loc not in result, 'Missing or duplicate location: '+fid)
            result[loc] = (x['eligibilityStatus'],{
                (p['propertyId'],p['dimension'],p['unit']) for p in x['requiredProperties']})
        return result
    old, new = index(left,before), index(right,after)
    return bool(old) and old.keys()==new.keys() and all(
        (status!='eligible' or new[loc][0]=='eligible') and props<=new[loc][1]
        for loc,(status,props) in old.items())


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--baseline',type=Path,required=True)
    ap.add_argument('--frontend',type=Path,required=True)
    ap.add_argument('--selections',type=Path)
    ap.add_argument('--jobs',type=int,default=1)
    ap.add_argument('--full',action='store_true')
    args=ap.parse_args()
    check(args.jobs>0 and args.frontend.is_file(),'Check frontend and jobs')
    old=read(args.baseline/'batch/batch-evaluation.json')
    check(old['batchIdentity']==BASE and old['caseCount']==400,'Wrong Phase452 batch')
    before=rows(old)
    names=set(before) if args.full else {f'case_{i:03}' for i in PILOT}
    corpus=Path('experiment/corpus/rv64-semantic-corpus-400.zip')
    check(hashlib.sha256(corpus.read_bytes()).hexdigest()==CORPUS,'Wrong corpus')
    sources, counts={},{}
    with zipfile.ZipFile(corpus) as z:
        root='rv64-semantic-corpus-400/'
        manifest=json.loads(z.read(root+'manifest.json'))
        for p in manifest['programs']:
            k=Path(p['file']).stem
            if k in names:
                sources[k]=z.read(root+p['file'])
                counts[k]=len(p['probes'])
                check(sources[k]==(args.baseline/'input'/(k+'.c')).read_bytes(),k+' changed')
    check(set(sources)==names,'Missing corpus members')
    root=Path('experiment/results')
    root.mkdir(exist_ok=True)
    out=Path(tempfile.mkdtemp(dir=root.resolve(),prefix='phase454-'))
    print('OUT='+str(out),flush=True)
    batch=run(out,names,sources,args)
    errors=[]; gaps=[]; selected={}; details={}
    for k,r in sorted(rows(batch).items()):
        levels=r['programValidationLevels']
        if r['status']!=before[k]['status'] or levels!=before[k]['programValidationLevels']:
            errors.append([k,'baseline changed',r['status'],levels])
        if before[k]['programValidationLevels']['L2']!='verified':
            continue
        req=demands(out,r)
        details[k]=req
        if len(req)!=counts[k] or len({x['fragmentId'] for x in req})!=counts[k]:
            errors.append([k,'fragment coverage'])
        props={p['propertyId'] for x in req for p in x['requiredProperties']}
        if levels['L3']=='verified':
            if props!={'ordinary-memory.executed-fence'}:
                errors.append([k,'changed bounded scope'])
            continue
        if any(x['eligibilityStatus'] not in ('eligible','not_applicable') for x in req):
            gaps.append(k)
        if any(x['eligibilityStatus']=='eligible' for x in req):
            selected[k]=req
        # These are regression assertions only. They never drive route selection.
        for group,prop in [((55,58,127,134,331),'synchronization.fragment-events'),
                           ((13,37),'control.fragment-events'),((161,173,175),'memory.fragment-access')]:
            if k in {f'case_{i:03}' for i in group} and prop not in props:
                errors.append([k,'expected property absent',prop])
        print(k,sorted(props),[x['eligibilityStatus'] for x in req],flush=True)
    (out/'requirements.json').write_text(json.dumps(details,indent=2))
    coverage=batch['l3Coverage']
    if coverage['coverageErrorCases'] or coverage['unclassifiedWithoutRequirement']:
        errors.append(['coverage audit failed'])
    if not selected:
        errors.append(['no discovered demand'])
    report=dict(defaultBatch=batch['batchIdentity'],coverage=coverage,errors=errors,
                classificationGaps=gaps,requiresExecution=sorted(selected),executedVerified=[])
    def save():
        (out/'audit.json').write_text(json.dumps(report,indent=2))
    save()
    if args.selections and selected and not errors:
        dest=out/'configured'
        observed=run(dest,set(selected),sources,args,args.selections)
        report['configuredBatch']=observed['batchIdentity']
        report['configuredCoverage']=observed['l3Coverage']
        if observed['l3Coverage'].get('coverageErrorCases'):
            errors.append(['configured coverage audit failed'])
        for k,r in sorted(rows(observed).items()):
            req=demands(dest,r)
            levels=r['programValidationLevels']
            matched = preserves_demand(out, dest, k, sources[k], selected[k], req)
            receipts=r.get('l3Coverage',{}).get('counts',{})
            eligible=sum(x['eligibilityStatus']=='eligible' for x in req)
            if (not eligible or any(receipts.get(field)!=eligible for field in
                                    ('attempted','completeExecution','architecturalIntentVerified'))
                    or not matched
                    or any(x['eligibilityStatus'] not in ('eligible','not_applicable') for x in req)
                    or r['status']!='verified' or any(levels.get(l)!='verified' for l in ('L0','L1','L2','L3'))):
                errors.append([k,'incomplete configured evaluation',levels,r.get('reasonCodes')])
            else:
                report['executedVerified'].append(k)
        save()
    print('Classification gaps:',gaps,'Errors:',errors)
    print('Discovery candidates:',len(selected),'Configured verified:',len(report['executedVerified']))
    if not args.selections:
        print('Discovery only. No additional execution claimed.')
    return 3 if errors else 2 if gaps else 0


if __name__=='__main__':
    sys.exit(main())
