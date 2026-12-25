"""Offline prerequisite replay only. Never write to an experiment or approve a route."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import tempfile
import zipfile

from riscv2x86_py.l3_pending import pending_profile
from riscv2x86_py.translation_artifact_binding import artifacts_from_report
from riscv2x86_py.translation_attempt import load_translation_attempt_archive


def replay(z, frontend):
    diagnosis = json.loads(z.read('diagnosis.json'))
    if diagnosis['errors']:
        raise ValueError('incomplete original diagnosis')
    rows = [(r['fragmentId'],(k,r)) for k,v in diagnosis['cases'].items() for r in v if r['refused']]
    todo = dict(rows)
    if not rows or len(rows)!=len(todo):
        raise ValueError('missing or repeated refusal')
    digest = 'sha256:'+hashlib.sha256(frontend.read_bytes()).hexdigest()
    counts = Counter()
    errors = []
    print('Batch',diagnosis['batchIdentity'],'frontend',digest)
    with tempfile.TemporaryDirectory() as tmp:
        # Use fixed private names. Never extract member paths or run archive commands.
        report, archive = Path(tmp)/'report.json', Path(tmp)/'attempts.json'
        for name in sorted(z.namelist()):
            if not name.endswith('.attempts.json'):
                continue
            original = name[:-len('.attempts.json')]
            report.write_bytes(z.read(original))
            findings = json.loads(report.read_bytes())['findings']
            if not any(f['fragment']['id'] in todo for f in findings):
                continue
            archive.write_bytes(z.read(name))
            artifacts = artifacts_from_report(report,load_translation_attempt_archive(archive))
            for i,f in enumerate(findings):
                fid = f['fragment']['id']
                if fid not in todo:
                    continue
                key,row = todo.pop(fid)
                art = artifacts[f'finding:{i}:{fid}']
                a = f['approvalArtifact']
                p = pending_profile(f,art)
                props = [x['propertyId'] for x in p['requiredProperties']]
                bound = bool(art.proof_identity and p['producer']['proofIdentity']==art.proof_identity)
                if not bound or art.effect_relation_set_identity or p['complete']:
                    errors.append([key,i,'proof or refusal mismatch'])
                counts['reviewed']+=1
                counts['positive' if props else 'unresolved']+=1
                print(key,i,row['pattern'],'bound',bound,'demands',props)
                print('  source effects',[(e['effectKind'],e['logicalSubject']) for e in
                      a['l2EffectProofFacts']['sourceEffects']])
                frag=f['fragment']
                candidate=frag['compilerFragmentAuthority']['candidate']
                for b in candidate['operandBindings']:
                    idx=b['operandIndex']
                    gnu=(frag['outputs']+frag['inputs'])[idx]
                    print('  slot',idx,gnu['constraint'],b['access'],b['widthBits'],
                          'declaration',bool(b['declarationIdentity']),
                          'carrier',candidate['operandCarriers'][idx].get('carrierKind'))
                if a.get('l2LrscProofFacts') is not None:
                    try:
                        from riscv2x86_py.l2_lrsc_authority import materialize
                        snap=str(PurePosixPath(original).with_name('compiler-candidates.json'))
                        failures=[]
                        result=materialize(f,json.loads(z.read(snap))['functions'],digest,failure_details=failures)
                        if result is None:
                            errors.append([key,i,failures])
                        else:
                            counts['sequenceRebuilt']+=1
                            print('  rebuilt',result.schema_version,'complete',result.complete)
                            if not result.complete:
                                errors.append([key,i,'incomplete sequence'])
                    except Exception as exc:
                        errors.append([key,i,type(exc).__name__,str(exc)])
    if todo:
        errors.append(['missing',sorted(todo)])
    print(json.dumps(dict(counts=counts,errors=errors,semanticApproval=False),indent=2))
    return int(bool(errors))


if __name__ == '__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('archive',type=Path)
    parser.add_argument('--frontend',type=Path,required=True)
    args=parser.parse_args()
    with zipfile.ZipFile(args.archive) as z:
        raise SystemExit(replay(z,args.frontend))
