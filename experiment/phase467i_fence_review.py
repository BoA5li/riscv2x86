"""Repeat pinned single-fence discovery and inspect optional closed routing.

No synthetic contracts. The optional closed configuration only builds an
inventory. It cannot grant verification or replace the original evidence.
"""
import argparse
import json
from pathlib import Path

from phase467f4f_audit import corpus, require, save
from riscv2x86_py.automatic_batch_cli import prepare_automatic_inventory, BATCH_DESCRIPTOR_NAME
from riscv2x86_py.batch_evaluation_cli import run_batch_evaluation


def read(path):
    return json.loads(path.read_bytes())


def flags(request):
    cmd = request['translationCommand']
    return [k for k in ('--discover-l3', '--closed-program', '--immutable-driver',
                        '--instruction-stream-sync-registry') if k in cmd]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit', type=Path, required=True, help='original F4F audit root')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = args.audit.resolve(strict=True)
    batch = root/'discovery/batch'
    source = root/'input'
    out = args.output.resolve()
    data = read(batch/'batch-evaluation.json')
    require(data['batchIdentity'] == read(root/'summary.json')['batchIdentity'], 'batch mismatch')
    old = {x['caseId']: x for x in data['cases']}
    selected, frontends, rows = set(), set(), {}
    for key, (content, probes) in corpus().items():
        if len(probes) != 1:
            continue
        probe, = probes.values()
        if probe['ops'] not in (['fence'], ['fence.i']):
            continue
        req = read(batch/'cases'/key/'evaluation-request.json')
        path = (Path(req['sourceRoot'])/req['sourceRelativePath']).resolve(strict=True)
        require(path == source/(key+'.c') and path.read_bytes() == content, key+' source drift')
        selected.add(path)
        cmd = req['translationCommand']
        frontends.add(Path(cmd[cmd.index('--frontend')+1]).resolve(strict=True))
        rows[key] = dict(ops=probe['ops'], originalFlags=flags(req),
                         originalLevels=old[key]['programValidationLevels'],
                         originalReasons=old[key]['reasonCodes'])
    require(selected and len(frontends) == 1, 'empty selection or ambiguous frontend')
    frontend, = frontends
    out.mkdir(parents=True, exist_ok=False)
    for closed, folder in [(False,'discovery'), (True,'closed-plan')]:
        inv = out/folder
        inventory = prepare_automatic_inventory(source, inv, frontend=frontend, timeout=600,
            selected_sources=frozenset(selected), closed_program=closed)
        entries = {entry['caseId']: entry for entry in inventory['programs']}
        for key, row in rows.items():
            row[folder+'Context'] = {k:entries[key][k] for k in
                ('hasMain','harnessMode','explicitHarnessManifest','inspectionError')}
            req = read(inv/'cases'/key/BATCH_DESCRIPTOR_NAME)['request']
            row[folder] = flags(req)
            if not closed:
                require(row[folder] == row['originalFlags'], key+' discovery route drift')
        save(out/'routing.json', rows)
    result = run_batch_evaluation(out/'discovery/cases', out/'batch', jobs=2)
    require(len(rows) == len(result['cases']) and
            set(rows) == {x['caseId'] for x in result['cases']}, 'case membership')
    for item in result['cases']:
        key = item['caseId']
        case = out/'batch/cases'/key
        req = read(case/'evaluation-request.json')
        report = case/'work'/req['translatedReport']
        findings = read(report).get('findings', []) if report.is_file() else []
        approvals = [f.get('approvalArtifact') or {} for f in findings]
        rows[key].update(status=item['status'], levels=item['programValidationLevels'],
            reasons=item['reasonCodes'], reportPresent=report.is_file(),
            authorityReasons=[a.get('l2AuthorityMaterializationReasonCode') for a in approvals],
            sidecarComplete=[(a.get('l2AuthoritySidecar') or {}).get('complete') for a in approvals])
    summary = dict(originalBatch=data['batchIdentity'], newBatch=result['batchIdentity'],
                   closedPlanExecuted=False, semanticApproval=False, cases=rows)
    save(out/'review.json', summary)
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
