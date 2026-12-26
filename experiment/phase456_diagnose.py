"""Read-only L3 refusal diagnosis. No approval, execution or mutation of the batch."""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from riscv2x86_py.l3_discovery import produce
from riscv2x86_py.l3_pending import pending_profile
from riscv2x86_py.translation_artifact_binding import artifacts_from_report
from riscv2x86_py.translation_attempt import load_translation_attempt_archive


def show(label, value):
    print(label, json.dumps(value, ensure_ascii=False, sort_keys=True))


def trace(frame, event, arg):
    if (event == 'exception' and frame.f_code.co_name == 'bind_compiler_provenance'
            and str(arg[1]) == 'COMPILER_AUTHORITY_CANONICAL_OPERAND_MISMATCH'):
        d = frame.f_locals
        b = d.get('binding') or {}
        show('mismatch', dict(index=d['operand'].operand_index,
             differences={k: [v, b.get(k)] for k, v in d['expected'].items()
                          if v != b.get(k)}))
        import traceback
        print('callers', ' > '.join(x.name for x in traceback.extract_stack(frame)[-9:]))
    return trace


def inspect(report, counts):
    data = json.loads(report.read_bytes())
    fs = data['findings']
    todo = [(i, f) for i, f in enumerate(fs)
            if (f.get('l3IntentDisposition') or {}).get('status') == 'prerequisites_missing']
    if not todo:
        return
    print('REPORT', report)
    archive = load_translation_attempt_archive(Path(str(report)+'.attempts.json'))
    artifacts = artifacts_from_report(report, archive)
    for i, f in todo:
        fid = f['fragment']['id']
        a = f['approvalArtifact']
        art = artifacts[f'finding:{i}:{fid}']
        p = pending_profile(f, art, allow_relation=True)
        counts['refusals'] += 1
        counts['relation_present' if art.effect_relation_set_identity else 'relation_missing'] += 1
        show('fragment', dict(index=i, id=fid, plan=a.get('planId'),
             renderer=a.get('rendererContractIdentity'), reasons=f['l3IntentDisposition']['reasonCodes'],
             relation=art.effect_relation_set_identity,
             pendingBound=bool(art.proof_identity and p['producer']['proofIdentity']==art.proof_identity),
             demands=p['requiredProperties']))
        facts = a.get('l2EffectProofFacts') or {}
        show('proofKeys', sorted(facts))
        for key in ('sourceEffects', 'targetEffects', 'effectRelations'):
            show(key, [{k:v for k,v in x.items() if k in
                 ('effectKind','logicalSubject','access','widthBits','relationKind')}
                 if isinstance(x,dict) else x for x in facts.get(key) or []])
        show('relationFields', {k:bool(v) for k,v in a.items() if 'relation' in k.lower()})
        frag = f['fragment']
        cand = frag['compilerFragmentAuthority']['candidate']
        for b in cand['operandBindings']:
            idx = b['operandIndex']
            show('operand', dict(index=idx, constraint=(frag['outputs']+frag['inputs'])[idx]['constraint'],
                 access=b['access'],width=b['widthBits'],signedness=b.get('signedness'),
                 declaration=bool(b.get('declarationIdentity'))))
    transcript = json.loads(Path(str(report)+'.l3-intent-production.json').read_bytes())
    if 'request' in transcript:
        old = sys.gettrace()
        try:
            sys.settrace(trace)
            response = produce(transcript['request'])
        finally:
            sys.settrace(old)
        if response != transcript['response']:
            raise ValueError('discovery replay differs')
        counts['replayedReports'] += 1
    elif transcript.get('producerInvoked') is not False:
        raise ValueError('missing request')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('out', type=Path)
    root = parser.parse_args().out
    counts = Counter()
    reports = sorted((root/'batch/cases').glob('*/work/translation-work/translated_report.json'))
    print('reports', len(reports))
    for report in reports:
        try:
            inspect(report, counts)
        except Exception as exc:
            counts['errors'] += 1
            print('ERROR',report,type(exc).__name__,str(exc)[:300])
    show('diagnosis', counts)
    sys.exit(int(not counts['refusals'] or bool(counts['errors'])))
