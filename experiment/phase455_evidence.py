"""Read-only comparison of source signals and archived L3 prerequisites.

Output is diagnostic only. No execution, classification or approval is granted.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import zipfile


def signals(profile):
    # Positive signals only. An empty list cannot establish absence.
    result = []
    memory = profile.memory_shape
    control = profile.control_flow_shape
    order = profile.ordering_shape
    if memory.complete and (memory.reads or memory.writes or memory.atomic):
        result.append('memory.fragment-access')
    if control.complete and (control.continuation_count or control.direct_jump or
                             control.external or control.indirect or control.internal_branch or
                             control.multiple_exits):
        result.append('control.fragment-events')
    if ((order.complete and (order.memory_barrier or order.instruction_visibility))
            or (memory.complete and memory.atomic)
            or (profile.privileged_shape.complete and profile.privileged_shape.present)):
        result.append('synchronization.fragment-events')
    return sorted(result)


def observe(finding, attempt, artifact, requirement):
    approval = finding.get('approvalArtifact') or {}
    sidecar = approval.get('l2AuthoritySidecar')
    fid = finding['fragment']['id']
    if (fid != requirement['fragmentId'] or fid != attempt.fragment_id or
            fid != artifact.fragment_id or requirement['findingId'] != attempt.finding_id):
        raise ValueError('fragment binding mismatch')
    relation = artifact.effect_relation_set_identity
    if relation != attempt.effect_relation_set_identity:
        raise ValueError('archive binding mismatch')
    refused = 'l3.intent.effect-relation-required' in requirement['reasonCodes']
    if refused and relation:
        raise ValueError('refusal contradicts archive')
    stage = ('relation-present' if relation else
             'sidecar-absent' if sidecar is None else 'sidecar-without-relation')
    return dict(fragmentId=fid, stage=stage, refused=refused,
                proofIdentity=artifact.proof_identity, relationIdentity=relation,
                plan=approval.get('planId'), authorityComplete=attempt.l2_authority_complete,
                evidence={key:key in approval and approval[key] is not None for key in
                          ('l2EffectProofFacts','l2FragmentOperandBoundary','l2AuthoritySidecar')},
                decisions={k:v for k,v in approval.items() if k.startswith('l2') and
                           k.endswith(('Decision','Failure','ReasonCode'))},
                classification=requirement['eligibilityStatus'],
                required=[p['propertyId'] for p in requirement['requiredProperties']])


def collect(root):
    from riscv2x86_py.l2_semantic_profile import profile_from_finding
    from riscv2x86_py.translation_attempt import load_translation_attempt_archive
    from riscv2x86_py.translation_artifact_binding import artifacts_from_report
    batch = root/'batch'
    requirements = json.loads((root/'requirements.json').read_text())
    audit = json.loads((root/'audit.json').read_text())
    summary = json.loads((batch/'batch-evaluation.json').read_text())
    if audit['defaultBatch'] != summary['batchIdentity']:
        raise ValueError('batch identity mismatch')
    files = {root/'requirements.json', root/'audit.json'}
    results, errors = {}, []
    archives = list(root.rglob('*.attempts.json'))
    for case in summary['cases']:
        key = case['caseId']
        req = requirements.get(key, [])
        if not req:
            continue
        result = batch/case['resultPath']
        try:
            live = json.loads(result.read_text())['translationEvaluationLink']['l3Requirements']
            if live['requirements'] != req:
                raise ValueError('requirements differ from evaluation')
            by_id = {r['findingId']:r for r in req}
            if len(by_id) != len(req):
                raise ValueError('duplicate requirements')
            matches = []
            for path in archives:
                if 'configured' in path.relative_to(root).parts:
                    continue
                report = path.with_name(path.name[:-len('.attempts.json')])
                if not report.is_file():
                    continue
                findings = json.loads(report.read_text()).get('findings', [])
                ids = [f"finding:{i}:{f['fragment']['id']}" for i,f in enumerate(findings)]
                if set(ids) == set(by_id):
                    matches.append((path, report, findings, ids))
            local = [m for m in matches if result.parent in m[0].parents]
            matches = local or matches
            if len(matches) != 1:
                raise ValueError(f'expected one matching report, found {len(matches)}')
            path, report, findings, ids = matches[0]
            files.update([path, report, root/'input'/(key+'.c')])
            snapshot = report.with_name('compiler-candidates.json')
            if snapshot.is_file():
                files.add(snapshot)
            archive = load_translation_attempt_archive(path)
            artifacts = artifacts_from_report(report, archive)
            attempts = {a.finding_id:a for a in archive.attempts}
            rows = []
            for ident,f in zip(ids, findings):
                row = observe(f, attempts[ident], artifacts[ident], by_id[ident])
                try:
                    profile = profile_from_finding(f)
                    row.update(pattern=profile.pattern_kind.value, signals=signals(profile))
                except (ValueError, KeyError, TypeError) as exc:
                    row['profileError'] = str(exc)
                rows.append(row)
            results[key] = rows
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            errors.append([key, type(exc).__name__, str(exc)])
    counts = Counter(row['stage'] for rows in results.values() for row in rows)
    if sum(counts.values()) != audit['coverage']['recognizedFragmentCount']:
        errors.append('incomplete fragment coverage')
    return dict(batchIdentity=summary['batchIdentity'], semanticApproval=False,
                counts=dict(counts), cases=results, errors=errors), files


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    data, files = collect(root)
    report = json.dumps(data, indent=2)
    print(report)
    with zipfile.ZipFile(args.output, 'x', compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr('diagnosis.json', report)
        for path in sorted(files):
            if path.is_file() and path.resolve().is_relative_to(root):
                z.write(path, path.relative_to(root).as_posix())
    return int(bool(data['errors']))


if __name__ == '__main__':
    raise SystemExit(main())
