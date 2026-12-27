"""Run two configured campaigns through the public batch evaluator."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import traceback
import zipfile

from phase454_l3 import CORPUS, check, demands, read, rows, run, preserves_demand
from riscv2x86_py.l3_mechanism_selection import SCHEMA, LOCAL, load

# Acceptance oracle only. No case names reach the mechanism selection.
GROUPS = {
    'projection': (('projection',), {46:1,161:1,173:1,175:2}),
    'rmw': (('local-atomic','local-lrsc'), {55:1,58:1,127:1,134:1,331:1}),
}


def inspect_case(dest, row, expected, group):
    req = demands(dest,row)
    counts = row.get('l3Coverage',{}).get('counts',{})
    levels = row['programValidationLevels']
    key = row['caseId']
    print(key,row['status'],levels,counts,row.get('reasonCodes'),flush=True)
    for attempt in row.get('attempts',[]):
        for layer in (attempt.get('validation') or {}).get('layers',[]):
            if layer['level']=='L3' and layer['status']!='verified':
                print(key,'L3 detail',str(layer.get('detail'))[:2400])
    eligible = [x for x in req if x['eligibilityStatus']=='eligible']
    check(len(eligible)==expected and all(x['eligibilityStatus'] in ('eligible','not_applicable')
                                         for x in req),key+' classification')
    for item in eligible:
        props = {p['propertyId'] for p in item['requiredProperties']}
        check('memory.fragment-access' in props and
              (group!='rmw' or 'synchronization.fragment-events' in props),key+' missing property')
    check(row['status']=='verified' and all(levels.get(k)=='verified' for k in ('L0','L1','L2','L3'))
          and all(counts.get(k)==expected for k in ('eligibility','attempted','completeExecution',
                                                   'architecturalIntentVerified'))
          and len(row['l3FragmentResults'])==expected,key+' incomplete evidence')
    from riscv2x86_py.l3_production_acceptance import audit_evaluation
    audit=audit_evaluation(read(dest/'batch'/row['resultPath']))
    check(audit['status']=='verified' and audit['programExecutionUnitCount']==expected,
          key+' independent audit')
    (dest/(key+'-acceptance.json')).write_text(json.dumps(audit,indent=2))
    return req


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--frontend',type=Path,required=True)
    p.add_argument('--backends',type=Path,required=True)
    p.add_argument('--group',choices=(*GROUPS,'all'),default='all')
    p.add_argument('--jobs',type=int,default=1)
    args=p.parse_args()
    check(args.frontend.is_file() and args.jobs>0,'Invalid options')
    archive=Path('experiment/corpus/rv64-semantic-corpus-400.zip')
    check(hashlib.sha256(archive.read_bytes()).hexdigest()==CORPUS,'Wrong corpus')
    root=Path('experiment/results').resolve()
    root.mkdir(exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix='phase465-',dir=root))
    print('OUT='+str(out),flush=True)
    errors=[]
    passed={}
    for group,(mechanisms,expected) in GROUPS.items():
        if args.group not in ('all',group):
            continue
        try:
            names={f'case_{k:03d}':n for k,n in expected.items()}
            with zipfile.ZipFile(archive) as z:
                files=[x for x in z.namelist() if x.endswith('.c') and Path(x).stem in names]
                sources={Path(x).stem:z.read(x) for x in files}
            check(set(sources)==set(names) and len(files)==len(names),'Corpus members')
            selection=out/(group+'.json')
            paths={k:str((args.backends/LOCAL[k]/'backend.json').resolve(strict=True)) for k in mechanisms}
            selection.write_text(json.dumps(dict(schemaVersion=SCHEMA,backends=paths)))
            load(selection)
            base=out/(group+'-discovery')
            before=rows(run(base,set(names),sources,args))
            check(set(before)==set(names),'Discovery case set mismatch')
            dest=out/group
            batch=run(dest,set(names),sources,args,selection)
            check(not batch['l3Coverage'].get('coverageErrorCases'),'Coverage error')
            configured=rows(batch)
            check(set(configured)==set(names),'Configured case set mismatch')
            for key,row in sorted(configured.items()):
                try:
                    current=inspect_case(dest,row,names[key],group)
                    check(preserves_demand(base,dest,key,sources[key],demands(base,before[key]),current),
                          key+' demand changed')
                    passed[key]=names[key]
                except Exception as exc:
                    errors.append([key,str(exc)])
                    traceback.print_exc()
        except Exception as exc:
            errors.append([group,str(exc)])
            traceback.print_exc()
        for log in sorted(out.glob(group+'*/batch.log')):
            if errors:
                print(log,log.read_text(errors='replace')[-2200:])
    summary=dict(group=args.group,verifiedFragments=passed,errors=errors,allPassed=bool(passed) and not errors,
                 fullCorpusValidated=False,physicalMicroarchitectureClaimed=False)
    (out/'summary.json').write_text(json.dumps(summary,indent=2))
    print(json.dumps(summary,indent=2))
    return 0 if summary['allPassed'] else 3


if __name__=='__main__':
    raise SystemExit(main())
