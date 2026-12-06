#!/usr/bin/env python3
"""Reconcile one captured GMP RV64 library build with the frozen source census."""
import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import subprocess
import sys

from filter_rv64_c_corpus import DEFAULT as CANDIDATE_VIEW, SCHEMA as VIEW_SCHEMA, W

TOOLING = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLING / 'pytools'))

from riscv2x86_py import project_activation_batches as activation
from riscv2x86_py import project_instance_eligibility as eligibility
from riscv2x86_py.project_build_capture import inventory
from riscv2x86_py.project_build_records import identity
from riscv2x86_py.project_compile_context import digest


def source_sites():
    view = activation.read(CANDIDATE_VIEW / 'manifest.json')
    W['V1']['check_seal'](view, 'viewIdentity')
    if view['schemaVersion'] != VIEW_SCHEMA:
        raise ValueError('GMP_CANDIDATE_VIEW_INVALID')
    project, = (row for row in view['projects'] if row['id'] == 'gmp')
    artifact = project['artifacts']['site-decisions.jsonl.gz']
    raw = W['read_chunks'](CANDIDATE_VIEW / 'gmp', artifact)
    sites = [json.loads(line) for line in gzip.decompress(raw).splitlines()]
    if (len({row['siteIdentity'] for row in sites}) != project['counts']['sourceSites']
            or len(sites) != project['counts']['sourceSites']
            or any(row['project'] != 'gmp' for row in sites)
            or Counter(row['status'] for row in sites) != project['counts']['siteStatusCounts']):
        raise ValueError('GMP_CANDIDATE_SITE_PARTITION_INVALID')
    return view['viewIdentity'], sites


def checked_build(records_path, proof_path):
    proof = activation.read(proof_path)
    lock = W['read_lock'](TOOLING / 'experiment/corpora/real-projects-v2')
    spec, = (row for row in lock['sources'] if row['id'] == 'gmp')
    if proof.get('sourceSpec') != spec or proof.get('project') != 'gmp':
        raise ValueError('GMP_PINNED_SOURCE_RELEASE_REQUIRED')
    records = activation.read(records_path)
    if records.get('stageSelection') != 'build':
        raise ValueError('GMP_LIBRARY_BUILD_CAPTURE_REQUIRED')
    fresh = inventory(records['captureConfig'], stage='build')
    if fresh != records:
        raise ValueError('GMP_BUILD_CAPTURE_REPLAY_MISMATCH')
    runs = [row for row in fresh['runRecords'] if row['stage'] == 'build']
    if len(runs) != 1 or runs[0]['returnCode'] != 0:
        raise ValueError('GMP_SUCCESSFUL_LIBRARY_BUILD_REQUIRED')
    capture_root = Path(fresh['captureConfig']).parent
    start = activation.read(capture_root / 'runs' / (runs[0]['runId'] + '.start.json'))
    release_id = proof['releaseIdentity']
    # Reimport replays the source proof referenced by the actual build receipt.
    if (start['sourceReleaseIdentity'] != release_id or not start['sourceProof']
            or Path(start['sourceProof']).resolve() != Path(proof_path).resolve()):
        raise ValueError('GMP_BUILD_SOURCE_RELEASE_MISMATCH')
    outputs = [(action.get('observedOutput') or {}).get('elfHeader') or {}
               for action in fresh['actions']
               if action['kind'] == 'compile' and action['observedReturnCode'] == 0]
    if not any(elf.get('machine') == 243 and elf.get('classBits') == 64 for elf in outputs):
        raise ValueError('GMP_CAPTURED_RV64_COMPILE_REQUIRED')
    return proof, fresh


def reconcile(sites, records, occurrences, source_root):
    by_range = defaultdict(list)
    for site in sites:
        key = (site['sourcePath'], site['sourceDigest'], site['beginByte'], site['endByte'])
        by_range[key].append(site['siteIdentity'])
    by_occurrence = {row['instance']['activationIdentity']: row['instance'] for row in occurrences}
    by_site = defaultdict(list)
    instances = []
    for record in records:
        ast = by_occurrence[record['occurrenceIdentity']]
        spelling = record['locationEvidence'].get('definitionSlice')
        if ast['macroLocationPresent'] and not all(
                'spellingLoc' in ast['range'].get(endpoint, {}) for endpoint in ('begin', 'end')):
            spelling = None
        matches = []
        if spelling:
            location = Path(spelling['file'])
            relative = location.relative_to(source_root) if location.is_relative_to(source_root) else None
            if relative is not None:
                key = (relative.as_posix(), spelling['fileDigest'],
                       spelling['beginOffset'], spelling['endOffset'])
                matches = by_range.get(key, [])
        instance = {
            'occurrenceIdentity': record['occurrenceIdentity'],
            'contextIdentity': record['contextIdentity'],
            'translationUnit': record['translationUnit'],
            'eligibilityIdentity': record['eligibilityIdentity'],
            'astKind': ast['kind'], 'astPath': ast['astPath'],
            'macroLocationPresent': ast['macroLocationPresent'],
            'siteIdentity': matches[0] if len(matches) == 1 else None,
            'sourceSiteStatus': ('matched' if len(matches) == 1 else
                                 'ambiguous' if matches else
                                 'no-exact-source-site' if spelling else 'missing-spelling-range'),
            'candidateSiteIdentities': matches,
            'eligibilityStatus': record['eligibilityStatus'],
            'firstBlocker': record['firstBlocker'],
        }
        instances.append(instance)
        if instance['siteIdentity'] is not None:
            by_site[instance['siteIdentity']].append(instance['occurrenceIdentity'])
    reconciled = []
    for site in sites:
        hits = by_site.get(site['siteIdentity'], [])
        reconciled.append({**site, 'observedOccurrenceIdentities': hits,
                           'sourceSiteObservation': 'matched' if hits else 'not-matched'})
    return reconciled, instances


def summarize(plan_path, result_root, proof, build_records):
    ledger = activation.summarize(plan_path, result_root)
    ledger_path = result_root / 'activation-ledger.json'
    activation.write_new(ledger_path, ledger)
    qualification = eligibility.acquire(plan_path, result_root, ledger_path)
    eligibility_path = result_root / 'eligibility.json'
    activation.write_new(eligibility_path, qualification)
    view_id, sites = source_sites()
    release_files = {row['path']: row['digest'] for row in proof['entries'] if row['kind'] == 'file'}
    if any(release_files.get(row['sourcePath']) != row['sourceDigest'] for row in sites):
        raise ValueError('GMP_CENSUS_SOURCE_RELEASE_MISMATCH')
    sites, instances = reconcile(sites, qualification['records'], ledger['occurrences'],
                                 Path(proof['sourceRoot']))
    return {
        'schemaVersion': 'riscv2x86.gmp-captured-build-discovery.v1',
        'scope': 'one-captured-rv64-library-build-inspection-ast',
        'sourceReleaseIdentity': proof['releaseIdentity'],
        'buildInventoryIdentity': build_records['inventoryIdentity'],
        'sourceViewIdentity': view_id, 'activationPlanIdentity': ledger['planIdentity'],
        'activationLedgerIdentity': ledger['ledgerIdentity'],
        'eligibilityInventoryIdentity': qualification['eligibilityInventoryIdentity'],
        'capturedTranslationUnitCount': ledger['sourceCount'],
        'capturedCompileContextCount': ledger['contextCount'],
        'batchStatusCounts': ledger['batchStatusCounts'],
        'planningErrors': ledger['planningErrors'],
        'unresolvedBuildRecords': ledger['unresolvedBuildRecords'],
        'recordedInspectionAstCoverageComplete': ledger['recordedInspectionAstCoverageComplete'],
        'sourceSiteCount': len(sites),
        'sourceSiteObservationCounts': dict(Counter(s['sourceSiteObservation'] for s in sites)),
        'inspectionAstOccurrenceCount': len(instances),
        'occurrenceSourceSiteStatusCounts': dict(Counter(r['sourceSiteStatus'] for r in instances)),
        'nativeCompilerActivationConfirmed': False,
        'endToEndEligibilityAssessed': False,
        'upstreamCorpusCompletenessVerified': False,
        'sites': sites, 'instances': instances,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--records', type=Path, required=True)
    parser.add_argument('--source-proof', type=Path, required=True)
    parser.add_argument('--clang', required=True)
    parser.add_argument('--batch-sources', type=int, default=16)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        proof_digest = digest(args.source_proof)
        proof, records = checked_build(args.records, args.source_proof)
        plan = activation.make_plan(args.records, args.batch_sources, clang=args.clang, allow_partial=True)
        if plan['buildInventoryIdentity'] != records['inventoryIdentity']:
            raise ValueError('GMP_BUILD_RECORDS_CHANGED_BEFORE_DISCOVERY')
        args.output.mkdir()
        plan_path = args.output / 'activation-plan.json'
        activation.write_new(plan_path, plan)
        for index in range(len(plan['batches'])):
            if plan['planningErrors']:
                break
            print(f'GMP inspection batch {index + 1}/{len(plan["batches"])}', flush=True)
            activation.run_batch(plan_path, index, TOOLING, args.clang,
                                 args.output / f'batch-{index:04d}')
        report = summarize(plan_path, args.output, proof, records)
        if digest(args.source_proof) != proof_digest:
            raise ValueError('GMP_SOURCE_PROOF_CHANGED_DURING_DISCOVERY')
        path = args.output / 'discovery.json'
        activation.write_new(path, {**report, 'discoveryIdentity': identity(report)})
        print(json.dumps({'report': str(path), **{
            key: value for key, value in report.items()
            if key.endswith(('Count', 'Counts', 'CoverageComplete'))}}))
        return 0 if report['recordedInspectionAstCoverageComplete'] else 3
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({'error': type(exc).__name__, 'detail': str(exc)}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
