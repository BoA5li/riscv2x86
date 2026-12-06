#!/usr/bin/env python3
"""Build-log/database import and contextual inspection, not L0--L3 acceptance.

Context acquisition is separate from formal project evaluation. A bound project
build contract, entry and observation requirements must still be supplied to the
project-aware automatic runner; legacy defaults never stand in for this context.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys

# Allow invocation from the repository without installation.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'pytools'))
from riscv2x86_py.project_build_records import import_log, import_database, identity
from riscv2x86_py.project_compile_context import derive, acquire, validate
from riscv2x86_py.compiler_call_dependencies import validate as validate_dependencies
from riscv2x86_py.compiler_function_types import validate_inventory
from riscv2x86_py.project_inspection_replay import require_match


def inspect(records, *, clang=None, target='riscv64', sources=(), limit=None, asm_inventory=False):
    if (records.get('schemaVersion')!='riscv2x86.project-build-records.v1'
            or records.get('inventoryIdentity') != identity({k:v for k,v in records.items() if k!='inventoryIdentity'})
            or records.get('semanticApproval') is not False
            or records.get('buildSuccessVerified') is not False):
        raise ValueError('PROJECT_BUILD_INVENTORY_INVALID')
    selected = {str(Path(s).resolve()) for s in sources}; rows=[]; errors=[]; matched=set()
    for action in records['actions']:
        if action['kind']!='compile': continue
        try:
            context=derive(action)
            if selected and context['sourcePath'] not in selected: continue
            matched.add(context['sourcePath'])
            if limit is not None and len(rows)>=limit: continue
            row={'context':context, 'status':'context_ready' if context['inspectionReady'] else 'blocked',
                 'inspection':None,
                 'translationEvaluationBlockers':['PROJECT_BUILD_CONTRACT_AND_ROUTE_ASSESSMENT_REQUIRED']}
            elf=(action.get('observedOutput') or {}).get('elfHeader')
            if (context['inspectionReady'] and isinstance(elf,dict)
                    and (elf.get('machine')!={'riscv64':243,'x86_64':62}[target]
                         or elf.get('classBits')!=64)):
                row['status']='outside_source_target'
                row['translationEvaluationBlockers'].append('PROJECT_OBSERVED_SOURCE_TARGET_MISMATCH')
            captured=action.get('provenance',{}).get('kind')=='compiler-exec-capture'
            if records.get('unresolved') and not captured:
                row['translationEvaluationBlockers'].append('PROJECT_BUILD_RECORDS_UNRESOLVED')
            if clang and row['status']=='context_ready' and (captured or not records.get('unresolved')):
                try:
                    options={'include_asm_inventory':True} if asm_inventory else {}
                    row['inspection']=acquire(context,clang=clang,target=target,**options)
                    row['status']='inspected'
                except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
                    row['status']='inspection_failed'
                    row['inspectionFailure']={'type':type(exc).__name__,'detail':str(exc)}
            rows.append(row)
        except (OSError,ValueError,KeyError,TypeError) as exc:
            errors.append({'actionIdentity':action.get('actionIdentity'), 'detail':str(exc)})
    missing=sorted(selected-matched)
    if missing: errors.append({'reasonCode':'PROJECT_SELECTED_SOURCE_NOT_FOUND','sources':missing})
    body={'schemaVersion':'riscv2x86.real-project-context-preflight.v1',
          'buildInventoryIdentity':records['inventoryIdentity'], 'buildRecords':records,
          'records':rows,'errors':errors,'statusCounts':dict(Counter(r['status'] for r in rows)),
          'selection':{'sources':sorted(selected),'limit':limit,'target':target},
          'sourceCount':len({r['context']['sourcePath'] for r in rows}),
          'buildVariantCount':len(rows), 'buildRecordUnresolvedCount':len(records.get('unresolved', [])),
          'semanticApproval':False,'productionAcceptanceComplete':False}
    if asm_inventory:body['selection']['asmInventory']=True
    return dict(body, preflightIdentity=identity(body))


def replay(report):
    if (report.get('schemaVersion')!='riscv2x86.real-project-context-preflight.v1'
            or report.get('preflightIdentity')!=identity({k:v for k,v in report.items() if k!='preflightIdentity'})
            or report.get('semanticApproval') is not False
            or report.get('productionAcceptanceComplete') is not False):
        raise ValueError('PROJECT_PREFLIGHT_INVALID')
    records=report['buildRecords']
    if records['inventoryIdentity'] != report['buildInventoryIdentity']:
        raise ValueError('PROJECT_BUILD_INVENTORY_BINDING_MISMATCH')
    if records['inventoryIdentity'] != identity({k:v for k,v in records.items() if k!='inventoryIdentity'}):
        raise ValueError('PROJECT_BUILD_INVENTORY_INVALID')
    # Replay the recorded file, including physical-line provenance and argv.
    for provenance in {json.dumps(a['provenance'],sort_keys=True):a['provenance'] for a in records['actions']}.values():
        if provenance['kind']=='build-log':
            fresh=import_log(provenance['path'],records['actions'][0]['directory'])
        elif provenance['kind']=='compiler-exec-capture':
            from riscv2x86_py.project_build_capture import inventory
            fresh=inventory(provenance['configPath'],stage=provenance['stageSelection'])
        else: fresh=import_database(provenance['path'])
        if identity(fresh)!=identity(records): raise ValueError('PROJECT_BUILD_RECORD_REPLAY_MISMATCH')
        break
    actions={a['actionIdentity']:a for a in records['actions']}
    expected=inspect(records,target=report['selection']['target'],
                     sources=report['selection']['sources'],limit=report['selection']['limit'])
    if identity([r['context'] for r in expected['records']]) != identity([r['context'] for r in report['records']]):
        raise ValueError('PROJECT_SELECTED_CONTEXT_SET_MISMATCH')
    expected_rows={r['context']['contextIdentity']:r for r in expected['records']}
    for row in report['records']:
        base_row=expected_rows[row['context']['contextIdentity']]
        if (row['translationEvaluationBlockers']!=base_row['translationEvaluationBlockers']
                or (row['status'] in {'inspected','inspection_failed'} and base_row['status']!='context_ready')
                or (row['status'] not in {'inspected','inspection_failed'} and row['status']!=base_row['status'])):
            raise ValueError('PROJECT_PREFLIGHT_ASSESSMENT_MISMATCH')
        if row['status'] not in {'context_ready','blocked','inspected','inspection_failed','outside_source_target'}:
            raise ValueError('PROJECT_INSPECTION_STATUS_INVALID')
        if (row['status']=='inspected') != (row['inspection'] is not None):
            raise ValueError('PROJECT_INSPECTION_STATUS_MISMATCH')
        context=row['context']; validate(context)
        if identity(context['originalAction'])!=identity(actions.get(context['actionIdentity'])):
            raise ValueError('PROJECT_CONTEXT_ACTION_BINDING_MISMATCH')
        observation=row['inspection']
        if observation is not None:
            asm_inventory=report['selection'].get('asmInventory',False)
            if (type(asm_inventory) is not bool
                    or observation.get('schemaVersion')!=('riscv2x86.project-context-inspection.v2'
                        if asm_inventory else 'riscv2x86.project-context-inspection.v1')):
                raise ValueError('PROJECT_INSPECTION_ASM_MODE_MISMATCH')
            if (observation['inspectionIdentity']!=identity({k:v for k,v in observation.items() if k!='inspectionIdentity'})
                    or observation['contextIdentity']!=context['contextIdentity']):
                raise ValueError('PROJECT_INSPECTION_BINDING_MISMATCH')
            validate_inventory(observation['snapshot']['functionTypeInventory'])
            validate_dependencies(observation['snapshot']['dependencyManifest'])
            manifest=observation['snapshot']['dependencyManifest']
            options={'include_asm_inventory':True} if asm_inventory else {}
            fresh=acquire(context,clang=manifest['compilerCommand'][0],target=report['selection']['target'],**options)
            # Clang's raw AST embeds ephemeral allocation IDs; compare the
            # derived inventories and manifests, not its raw JSON byte digest.
            for key in ('functions','contextIdentity','compilerEquivalenceVerified','semanticApproval',
                        'productionAcceptanceComplete','contextAcquisitionConsistent'):
                require_match(key,context,observation[key],fresh[key])
            for key in ('inventory','functionTypeInventory','dependencyManifest','compilerCommand',
                        'compilerDigest','dependencyClosureVerified','semanticApproval'):
                require_match(key,context,observation['snapshot'][key],fresh['snapshot'][key])
            if asm_inventory:
                require_match('asmActivationInventory',context,
                    observation['snapshot']['asmActivationInventory'],fresh['snapshot']['asmActivationInventory'])
    return {'contextReplayComplete':True,'buildVariantCount':len(report['records']),
            'semanticApproval':False,'productionAcceptanceComplete':False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='operation',required=True)
    release=sub.add_parser('verify-source');release.add_argument('--lock',required=True)
    release.add_argument('--project',required=True);release.add_argument('--archive',required=True)
    release.add_argument('--source',required=True);release.add_argument('--output',required=True)
    download=sub.add_parser('download'); download.add_argument('--lock',required=True)
    download.add_argument('--directory',required=True); download.add_argument('--project',action='append',default=[])
    download.add_argument('--attempts',type=int,default=2)
    recipe=sub.add_parser('make-contract'); recipe.add_argument('--context-file',required=True)
    recipe.add_argument('--context-identity'); recipe.add_argument('--profile',required=True); recipe.add_argument('--output',required=True)
    log=sub.add_parser('import-log'); log.add_argument('--log',required=True)
    log.add_argument('--working-directory',required=True); log.add_argument('--output',required=True)
    capture=sub.add_parser('import-capture'); capture.add_argument('--capture',required=True)
    capture.add_argument('--stage'); capture.add_argument('--output',required=True)
    db=sub.add_parser('import-database'); db.add_argument('--database',required=True); db.add_argument('--output',required=True)
    scan=sub.add_parser('inspect'); scan.add_argument('--records',required=True); scan.add_argument('--output',required=True)
    scan.add_argument('--source',action='append',default=[]); scan.add_argument('--limit',type=int)
    scan.add_argument('--clang'); scan.add_argument('--target',choices=['riscv64','x86_64'],default='riscv64')
    scan.add_argument('--asm-inventory',action='store_true')
    scan.add_argument('--retain-blocked-contexts', action='store_true')
    native=sub.add_parser('native-build'); native.add_argument('--report',required=True)
    native.add_argument('--output',required=True); native.add_argument('--timeout-seconds',type=int,default=240)
    audit=sub.add_parser('replay'); audit.add_argument('--report',required=True)
    args=p.parse_args(argv)
    try:
        if args.operation=='verify-source':
            from riscv2x86_py.project_source_release import verify
            lock=json.loads(Path(args.lock).read_text())
            selected=[s for s in lock['sources'] if s['id']==args.project]
            if len(selected)!=1:raise ValueError('PROJECT_RELEASE_SPEC_REQUIRED')
            result=verify(selected[0],args.archive,args.source)
            with Path(args.output).open('x') as stream:json.dump(result,stream,indent=2)
            print(json.dumps({k:result[k] for k in ('project','version','releaseIdentity','sourceTreeMatchesRelease','semanticApproval','productionAcceptanceComplete')}))
            return 0
        if args.operation=='make-contract':
            from riscv2x86_py.project_build_contract import make
            value=json.loads(Path(args.context_file).read_text())
            contexts=([r['context'] for r in value['records']] if value.get('schemaVersion')=='riscv2x86.real-project-context-preflight.v1' else [value])
            selected=[c for c in contexts if args.context_identity is None or c['contextIdentity']==args.context_identity]
            if len(selected)!=1:raise ValueError('PROJECT_UNIQUE_CONTEXT_IDENTITY_REQUIRED')
            profile=json.loads(Path(args.profile).read_text())
            fields={'clang','targetCompiler','targetArguments','targetDirectory','sourceDriverArguments','targetDriverArguments'}
            if set(profile)!=fields:raise ValueError('PROJECT_EXPLICIT_BUILD_PROFILE_FIELDS_INVALID')
            result=make(selected[0],clang=profile['clang'],target_compiler=profile['targetCompiler'],
                target_arguments=profile['targetArguments'],target_directory=profile['targetDirectory'],
                source_driver_arguments=profile['sourceDriverArguments'],target_driver_arguments=profile['targetDriverArguments'])
            with Path(args.output).open('x') as stream:json.dump(result,stream,ensure_ascii=False,indent=2)
            print(json.dumps({'contractIdentity':result['contractIdentity'],'semanticApproval':False,'productionAcceptanceComplete':False}))
            return 0
        if args.operation=='download':
            from riscv2x86_py.project_archive_acquisition import fetch
            lock=json.loads(Path(args.lock).read_text()); failures=[]; found=set()
            for source in lock['sources']:
                if args.project and source['id'] not in args.project: continue
                found.add(source['id'])
                try: print(json.dumps(fetch(source,args.directory,attempts=args.attempts)))
                except (OSError,ValueError) as exc:
                    failures.append(source['id']); print(json.dumps({'project':source['id'],'error':str(exc)}))
            if set(args.project)-found: failures.extend(sorted(set(args.project)-found))
            return 2 if failures or not found else 0
        if args.operation=='native-build':
            from riscv2x86_py.project_native_build import build
            report=json.loads(Path(args.report).read_text())
            replay(report)
            if report['buildRecords'].get('unresolved') or report['errors']: raise ValueError('PROJECT_BUILD_RECORDS_UNRESOLVED')
            destination=Path(args.output); destination.mkdir(parents=True,exist_ok=False)
            results=[]
            for index,row in enumerate(report['records']):
                results.append(build(row['context'],destination/str(index),timeout=args.timeout_seconds))
            if not results: raise ValueError('PROJECT_NATIVE_EMPTY_SELECTION')
            print(json.dumps({'nativeCompileCount':len(results),'semanticApproval':False,'productionAcceptanceComplete':False}))
            return 0
        if args.operation=='import-log': result=import_log(args.log,args.working_directory)
        elif args.operation=='import-capture':
            from riscv2x86_py.project_build_capture import inventory
            result=inventory(args.capture,stage=args.stage)
        elif args.operation=='import-database': result=import_database(args.database)
        elif args.operation=='inspect':
            if args.retain_blocked_contexts and not args.asm_inventory:
                raise ValueError('PROJECT_PARTIAL_INSPECTION_REQUIRES_ASM_INVENTORY')
            if args.limit is not None and args.limit<1: raise ValueError('PROJECT_POSITIVE_LIMIT_REQUIRED')
            result=inspect(json.loads(Path(args.records).read_text()),clang=args.clang,
                           target=args.target,sources=args.source,limit=args.limit,asm_inventory=args.asm_inventory)
        else:
            print(json.dumps(replay(json.loads(Path(args.report).read_text())),ensure_ascii=False)); return 0
        # Exclusive create: do not overwrite earlier experimental evidence.
        with Path(args.output).open('x',encoding='utf-8') as stream:
            json.dump(result,stream,ensure_ascii=False,indent=2); stream.write('\n')
        print(json.dumps({k:result[k] for k in ('actionCounts','statusCounts','sourceCount','buildVariantCount',
            'importComplete','unresolved','semanticApproval','productionAcceptanceComplete') if k in result},ensure_ascii=False))
        retain_blocked = getattr(args, 'retain_blocked_contexts', False)
        incomplete = result.get('buildRecordUnresolvedCount') or any(
            r['status'] in {'blocked', 'inspection_failed'} for r in result.get('records', []))
        return 2 if (result.get('unresolved') or result.get('errors')
                     or not result.get('actions', result.get('records'))
                     or (incomplete and not retain_blocked)) else 0
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        error={'error':type(exc).__name__,'detail':str(exc),'semanticApproval':False}
        if hasattr(exc,'replay_difference'):error['replayDifference']=exc.replay_difference
        print(json.dumps(error,ensure_ascii=False),file=sys.stderr)
        return 2


if __name__=='__main__': raise SystemExit(main())
