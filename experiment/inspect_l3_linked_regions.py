#!/usr/bin/env python3
"""Inspect declared and structurally checked ranges in retained linked ELF images."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py import program_machine_inventory as inventory


def requested_function(value):
    owner, separator, name = value.partition('=')
    if not separator or not owner or not name:
        raise argparse.ArgumentTypeError('Expected OWNER=FUNCTION')
    return owner, name


def inspect(image, content, name):
    declared = inventory._derive_region(content.raw, name)
    selected = inventory.effective_region(declared)
    return {
        'image': image, 'function': name, 'functionSubject': declared['functionSubject'],
        'declaredExtent': declared['extentEvidence'],
        'declaredGaps': declared['gaps'], 'declaredFailureBytes': declared['failureByteWindows'],
        'rangeAttempt': declared.get('machineRegionAttempt'),
        'mappedRegionEvidence': selected.get('machineRegionEvidence'),
        'analyzedRange': [selected['virtualAddress'], selected['virtualAddress'] + selected['byteSize']],
        'linearByteDecodeComplete': selected['linearByteDecodeComplete'],
        'decodedByteCount': selected['decodedByteCount'],
        'structuralRegionClosed': inventory._structural_region_closed(selected),
        'gaps': selected['gaps'],
        'controlPrerequisites': selected['machineControlPrerequisites'],
        'externalTransfers': selected['externalTransferIdentities'],
        'instructions': selected['instructions'],
        'functionExtentVerified': False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--machine-evidence', type=Path, required=True)
    parser.add_argument('--function', type=requested_function, action='append', required=True)
    parser.add_argument('--side', choices=('source', 'target'), action='append', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        ref = d.snapshot(args.machine_evidence)
        evidence = d.read(ref['path'])
        d.checked(evidence, 'machineImpactEvidenceIdentity')
        if evidence['schemaVersion'] != 'riscv2x86.l3-machine-impact-evidence.v1':
            raise ValueError('Unexpected machine evidence schema')
        requests = {}
        for owner, name in args.function:
            requests.setdefault(owner, set()).add(name)
        known = {group['enclosingFunction'] for group in evidence['functionGroups']}
        if not requests.keys() <= known:
            raise ValueError('Requested owner missing from machine evidence')
        import pypcode  # Check the existing machine-analysis dependency before processing.
        images = {}
        subjects = []
        entries = {}
        decoders = {}
        for group in evidence['functionGroups']:
            owner = group['enclosingFunction']
            for side in sorted(set(args.side)):
                if owner not in requests:
                    continue
                link = group['sides'][side]
                image = link['linkedArtifact']
                if image['path'] not in images:
                    images[image['path']] = d.snapshot_content(image['path'])
                current, content = images[image['path']]
                if current != image:
                    raise ValueError('Linked image snapshot differs: ' + image['path'])
                elf = d.parse(content, readonly=True)
                machine = elf['machine']
                if machine != link['machine'] or elf['elfType'] not in (2, 3):
                    raise ValueError('Linked image machine or ELF type differs')
                # JSON object keys are strings. Use the stored key type before
                # sealing so sorting is identical after reading the report back.
                decoder_key = str(machine)
                if decoder_key not in decoders:
                    decoders[decoder_key] = inventory.decoder(machine)
                for name in sorted(requests[owner]):
                    key = d.identity({'image': image, 'function': name})
                    if key not in entries:
                        try:
                            entries[key] = inspect(image, content, name)
                        except (ValueError, OSError) as exc:
                            entries[key] = {'image': image, 'function': name, 'failure': str(exc)}
                    subjects.append({'groupIdentity': group['groupIdentity'], 'route': group['route'],
                                     'side': side, 'function': name, 'regionIdentity': key})
        counts = Counter('unavailable' if 'failure' in row else 'structural_region_closed'
                         if row['structuralRegionClosed'] else 'region_open' for row in entries.values())
        d.verify_snapshots([ref, *(snap[0] for snap in images.values())])
        result = d.seal({'schemaVersion': 'riscv2x86.l3-linked-region-evidence.v1',
                         'machineEvidence': ref, 'decoderVersion': pypcode.__version__,
                         'decoders': decoders, 'summary': dict(counts),
                         'subjects': subjects, 'regions': entries,
                         'qualificationModified': False, 'observationExecuted': False},
                        'linkedRegionEvidenceIdentity')
        with args.output.open('x', encoding='utf-8') as out:
            json.dump(result, out, indent=2)
            out.write('\n')
        print(json.dumps({'requests': len(subjects), 'byStatus': dict(counts)}))
        print(args.output.resolve())
        return 0
    except (ImportError, KeyError, OSError, TypeError, ValueError) as exc:
        print(f'L3 linked region collection error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
