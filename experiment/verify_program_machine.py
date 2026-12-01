#!/usr/bin/env python3
"""Run retained-image analysis and two independent original checker processes.

This orchestrates analyze_program_machine.py; it does not validate a program or
execute any corpus binary. Every output directory must be new.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


def diagnostics(analysis):
    """Small uploadable view of rederived facts, never a proof consumer."""
    output = {'schemaVersion': 'riscv2x86.machine-obligation-diagnostics.v1',
              'analysisIdentity': analysis['analysisIdentity'], 'functions': [],
              'programProofProduced': False, 'semanticApproval': False,
              'scope': 'rederived-local-proof-and-missing-premise-summary-not-program-acceptance'}
    for row in analysis['functions']:
        facts = row['facts']; graph = facts['derivedCallContracts']
        records = graph['functions']; dependencies = [d for f in records for d in f['dependencies']
                                                    if d['reachableUnderDerivedNormalFlow']]
        side = {'side': row['side'], 'functionSymbol': facts['functionSymbol'],
                'analyzedFunctionCount': graph['analyzedFunctionCount'],
                'analyzedCodeBytes': graph['analyzedCodeBytes'],
                'ordinaryNormalFrameFunctionCount': sum(f['contract']['normalFrameTransferVerified'] for f in records),
                'conditionalNormalFrameFunctionCount': sum(bool((f.get('conditionalFrameContract') or {}).get(
                    'normalFrameTransferUnderSeparationVerified')) for f in records),
                'rootNormalFrameTransferVerified': graph['rootContract']['normalFrameTransferVerified'],
                'rootFrameMemoryEffects': graph['rootContract'].get('frameMemoryEffects'),
                'normalFrameMemoryEffects': [
                    {'functionSymbol': f['functionSymbol'],
                     'functionSubject': f['functionSubject'],
                     'frameContractIdentity': f['contract']['contractIdentity'],
                     'frameMemoryEffects': f['contract'].get('frameMemoryEffects')}
                    for f in records if f['contract']['normalFrameTransferVerified']],
                'unboundDynamicCallCount': sum(d.get('bindingScope') == 'dynamic-slot-selection-unproved'
                                               for d in dependencies),
                'functionsWithOpenObligations': []}
        for f in records:
            contract = f['contract']; conditional = f.get('conditionalFrameContract')
            if contract['normalFrameTransferVerified'] or contract['noNormalReturnVerified']:
                continue
            cfg = f['regionDiagnostics']
            item = {'functionSymbol': f['functionSymbol'], 'functionSubject': f['functionSubject'],
                    'reasonCodes': contract['reasonCodes'], 'conditionalFrameContract': conditional,
                    'nonFrameWrites': [access for access in f['memoryAccessRequirements']
                                       if access['access'] == 'write' and not access['withinCurrentAllocatedFrame']],
                    'indirectTargets': [{k: v for k, v in target.items() if k != 'valueDependencies'}
                                        for target in cfg['indirectControlTargets']]}
            side['functionsWithOpenObligations'].append(item)
        output['functions'].append(side)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--function', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    cli = root / 'experiment/analyze_program_machine.py'
    output = Path(args.output).absolute()
    try:
        manifest = Path(args.manifest).resolve(strict=True)
        if not manifest.is_file():
            raise ValueError('MACHINE_CHECK_MANIFEST_FILE_REQUIRED')
        output.mkdir(parents=True, exist_ok=False)
        env = dict(os.environ, PYTHONPATH=str(root / 'pytools'), PYTHONDONTWRITEBYTECODE='1')
        result = output / 'machine-analysis.json'
        stages = [
            ('machine-analysis', ['--manifest', str(manifest), '--function', args.function, '--output', str(result)]),
            ('machine-check-cached', ['--check', str(result)]),
            ('machine-check-no-cache', ['--check', str(result), '--verification-cache-mib', '0']),
        ]
        statuses = {}
        for name, argv in stages:
            with (output / (name + '.log')).open('xb') as stream:
                process = subprocess.run([sys.executable, str(cli), *argv,
                    '--profile-output', str(output / (name + '-profile.json'))],
                    stdout=stream, stderr=subprocess.STDOUT, env=env)
            statuses[name] = process.returncode
            if process.returncode:
                print(json.dumps({'stageStatuses': statuses, 'failedStage': name,
                                  'log': str(output / (name + '.log')), 'semanticApproval': False}))
                return 2
        equal = ((output / 'machine-check-cached.log').read_bytes() ==
                 (output / 'machine-check-no-cache.log').read_bytes())
        if not equal:
            raise ValueError('MACHINE_CHECK_CACHE_RESULTS_DIFFER')
        analysis = json.loads(result.read_text())
        summary = {'analysisIdentity': analysis['analysisIdentity'], 'stageStatuses': statuses,
                   'checkOutputsMatch': equal, 'functions': [], 'semanticApproval': False,
                   'programProofProduced': False, 'scope': analysis['scope']}
        for row in analysis['functions']:
            facts = row['facts']; cfg = facts['machineControlPrerequisites']
            graph = facts['derivedCallContracts']
            summary['functions'].append({
                'side': row['side'], 'functionSymbol': facts['functionSymbol'],
                'functionSubject': facts['functionSubject'],
                'machineRegionAttempt': facts.get('machineRegionAttempt'),
                'analysisCodeDigest': facts.get('analysisCodeDigest', facts['codeDigest']),
                'declaredFunctionBoundaryContradicted': facts['declaredFunctionBoundaryContradicted'],
                'reasonCodes': cfg['reasonCodes'], 'stackReasonCodes': cfg['stackReasonCodes'],
                'callSiteCount': len(cfg['callSites']), 'returnSiteCount': len(cfg['returnSites']),
                'tailTransferCandidateCount': len(cfg['tailTransferCandidates']),
                'terminalCallSiteCount': len(cfg['terminalCallSites']),
                'unknownAlignmentCallCount': sum(r['stackAlignmentStatus'] == 'unknown' for r in cfg['callSites']),
                'consumedNormalFrameCallCount': sum(r['calleeNormalFrameTransferVerified'] for r in cfg['callSites']),
                'normalFrameContract': graph['rootContract'],
                'analyzedFunctionCount': graph['analyzedFunctionCount'],
                'analyzedCodeBytes': graph['analyzedCodeBytes'],
                'unclosedFunctionRegions': [
                    {'functionRecordIndex': index, 'functionSymbol': function['functionSymbol'],
                     'functionSubject': function['functionSubject'],
                     'reasonCodes': function['contract']['reasonCodes'],
                     'regionDiagnostics': function['regionDiagnostics'],
                     'memoryAccessRequirementCount': len(function['memoryAccessRequirements']),
                     'nonFrameWriteRequirementCount': sum(
                         access['access'] == 'write' and not access['withinCurrentAllocatedFrame']
                         for access in function['memoryAccessRequirements'])}
                    for index, function in enumerate(graph['functions'])
                    if not (function['contract']['normalFrameTransferVerified'] or
                            function['contract']['noNormalReturnVerified'])],
                'unclosedDependencies': [dict(dep, callerFunctionSymbol=function['functionSymbol'],
                                              callerSubject=function['functionSubject'])
                    for function in graph['functions'] for dep in function['dependencies']
                    if dep['reachableUnderDerivedNormalFlow'] and (dep.get('reasonCode') or not dep.get('bindingChecked')
                    or not (dep.get('candidateNormalFrameTransferVerified') or dep.get('candidateNoNormalReturnVerified')))],
                'externalTargets': [{'entryAddress': target['entryAddress'],
                                     'disposition': target['disposition'],
                                     'symbol': target.get('symbol', {}).get('name'),
                                     'symbolNames': sorted({s['name'] for s in target.get('symbols', [])}
                                                          | {target['symbol']['name']} if target.get('symbol') else
                                                          {s['name'] for s in target.get('symbols', [])}),
                                     'slotAddress': target.get('slotAddress'),
                                     'runtimeBindingVerified': target['runtimeBindingVerified']}
                                    for target in facts['externalTransferIdentities']]})
        (output / 'summary.json').write_text(json.dumps(summary, indent=2, ensure_ascii=False) + '\n')
        (output / 'diagnostics.json').write_text(json.dumps(diagnostics(analysis), indent=2, ensure_ascii=False) + '\n')
        print(json.dumps(summary, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({'error': type(exc).__name__, 'detail': str(exc), 'semanticApproval': False}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
