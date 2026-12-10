#!/usr/bin/env python3
"""Collect build profiles and declared-root reference hints for pending L3 reviews."""

import argparse
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import re
import subprocess
import sys

import batch_l3_qualification_review as batch

d = batch.audit.d


def compile_options(arguments):
    """Keep order because a later define or undefine can override an earlier one."""
    options = []
    args = iter(arguments[1:])
    separated = {'-D', '-U', '-include', '-imacros', '-isystem', '-iquote', '-I', '--sysroot'}
    for arg in args:
        if arg in separated:
            options.append([arg, next(args)])
        elif arg.startswith(('-D', '-U', '-I', '-m', '-O', '-std=', '-f', '@', '--sysroot=')):
            options.append([arg])
    return options


@lru_cache(maxsize=None)
def read_pinned(path, digest):
    reference, content = d.snapshot_content(path)
    if reference['digest'] != digest:
        raise ValueError(f'Evidence changed: {path}')
    return d.strict_json(content.raw)


def source_profile(candidate):
    ref = candidate['evidence']['preparedInput']
    prepared = read_pinned(ref['path'], ref['digest'])
    d.checked(prepared, 'originalInputIdentity')
    bundle = prepared['bundle']
    binding = read_pinned(bundle['path'], bundle['digest'])
    path = binding['nativeInputReceiptPath']
    receipt_ref, content = d.snapshot_content(path)
    receipt = d.strict_json(content.raw)
    d.checked(receipt, 'nativeInputIdentity')
    context = receipt['context']
    if context['contextIdentity'] != candidate['contextIdentity']:
        raise ValueError('Native source context does not match candidate')
    action = context['originalAction']
    d.checked(action, 'actionIdentity')
    return {'compiler': action['arguments'][0], 'options': compile_options(action['arguments']),
            'actionIdentity': action['actionIdentity'], 'receipt': receipt_ref}


def select_root_objects(campaign, roots):
    seen = set()
    for side, captures in sorted(campaign['captureReferences'].items()):
        for capture in captures:
            records = read_pinned(capture['path'], capture['digest'])
            for action in records['actions']:
                inputs = action.get('observedCompileInputs') or {}
                source = inputs.get('sourcePath')
                if (action['kind'] != 'compile' or not source
                        or Path(source).resolve() not in roots):
                    continue
                identity = action['actionIdentity']
                if (side, identity) not in seen:
                    seen.add((side, identity))
                    yield side, action


def object_references(campaign, roots, nm):
    objects, issues = [], []
    source_refs = {path: d.snapshot(path) for path in roots}
    for side, action in select_root_objects(campaign, roots):
        d.checked(action, 'actionIdentity')
        output = action.get('observedOutput') or {}
        source = action['observedCompileInputs']['sourcePath']
        description = {'side': side, 'source': source,
                       'actionIdentity': action['actionIdentity']}
        try:
            if (action.get('observedReturnCode') != 0 or not output.get('path')
                    or not output.get('digest')):
                raise ValueError('Successful captured object output unavailable')
            source_ref = source_refs[Path(source).resolve()]
            if source_ref['digest'] != action['observedCompileInputs'].get('sourceDigest'):
                raise ValueError('Contract source digest differs from captured compile input')
            ref = d.snapshot(output['path'])
            if ref['digest'] != output['digest']:
                raise ValueError('Captured object digest differs')
            result = subprocess.run([nm, '-P', '-u', ref['resolvedPath']],
                                    text=True, capture_output=True, check=False, timeout=30)
            if result.returncode or result.stderr.strip():
                raise ValueError(result.stderr.strip() or f'nm exited {result.returncode}')
            symbols = sorted({row.split()[0] for row in result.stdout.splitlines() if row.split()})
            d.verify_snapshot(ref)
            objects.append(dict(description, object=ref, undefinedSymbols=symbols))
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            issues.append(dict(description, reason=str(exc)))
    return objects, issues


def collect(groups, roots, objects):
    source_text = {path: path.read_text(errors='replace').splitlines() for path in roots}
    results = []
    for group in groups:
        function = group['enclosingFunction']
        names = {function, function.removeprefix('__g')}
        mention = re.compile(r'\b(?:' + '|'.join(map(re.escape, sorted(names))) + r')\s*\(')
        hints = [{'file': str(path), 'line': n, 'text': line.strip()}
                 for path, lines in source_text.items()
                 for n, line in enumerate(lines, 1) if mention.search(line)]
        references = [{key: value for key, value in item.items() if key != 'undefinedSymbols'}
                      for item in objects if names.intersection(item['undefinedSymbols'])]
        profiles = defaultdict(list)
        missing = []
        for row in group['candidates']:
            try:
                profile = source_profile(row)
                signature = d.identity({key: profile[key] for key in ('compiler', 'options')})
                profiles[signature].append({'route': row['route'],
                                            'contextIdentity': row['contextIdentity'],
                                            'subjectIdentity': row['subjectIdentity'], **profile})
            except (OSError, ValueError, KeyError, TypeError, StopIteration) as exc:
                missing.append({'subjectIdentity': row['subjectIdentity'], 'reason': str(exc)})
        results.append({
            'sourceFile': group['sourceFile'], 'enclosingFunction': function,
            'candidateCount': len(group['candidates']), 'routeCounts': group['routeCounts'],
            'sourceCompileProfiles': dict(profiles), 'sourceCompileProfileIssues': missing,
            'declaredRootSourceMentions': hints, 'declaredRootObjectReferences': references,
        })
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', required=True, type=Path)
    parser.add_argument('--qualification', required=True, type=Path)
    parser.add_argument('--campaign', required=True, type=Path)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--contract-source', required=True, action='append', type=Path)
    parser.add_argument('--nm', default='nm')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    try:
        inventory_ref, inventory = batch.audit.frozen_input(
            args.inventory, batch.audit.INVENTORY, 'inventoryIdentity')
        result_ref, qualification = batch.audit.frozen_input(
            args.qualification, batch.audit.RESULT, 'qualificationIdentity')
        if qualification['inventory'] != inventory_ref:
            raise ValueError('Qualification and inventory refer to different subjects')
        campaign_ref = d.snapshot(args.campaign)
        campaign = read_pinned(campaign_ref['path'], campaign_ref['digest'])
        d.checked(campaign, 'qualificationIdentity')
        roots = {path.resolve(strict=True) for path in args.contract_source}
        root_refs = [d.snapshot(path) for path in sorted(roots)]
        groups, blocked = batch.pending_groups(inventory, qualification,
                                               args.source_root.resolve(strict=True))
        objects, object_issues = object_references(campaign, roots, args.nm)
        results = collect(groups, roots, objects)
        d.verify_snapshots([inventory_ref, result_ref, campaign_ref, *root_refs])
        summary = Counter()
        for group in results:
            summary.update({
                'pendingGroups': 1, 'pendingCandidates': group['candidateCount'],
                'groupsWithMultipleSourceCompileProfiles': len(group['sourceCompileProfiles']) > 1,
                'groupsWithRootSourceMentions': bool(group['declaredRootSourceMentions']),
                'groupsWithRootObjectReferences': bool(group['declaredRootObjectReferences']),
                'groupsWithMissingProfiles': bool(group['sourceCompileProfileIssues']),
            })
        summary.update({'ungroupedPending': len(blocked), 'rootObjectCount': len(objects),
                        'rootObjectIssues': len(object_issues)})
        batch.audit.write(args.output, {
            'scope': 'source_compile_profiles_and_direct_reference_hints',
            'inventory': inventory_ref, 'qualification': result_ref, 'campaign': campaign_ref,
            'contractSources': root_refs, 'summary': dict(summary), 'groups': results,
            'rootObjects': objects, 'rootObjectIssues': object_issues, 'ungrouped': blocked,
        })
        print(json.dumps(dict(summary)))
        print(args.output.resolve())
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'L3 difference collection error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
