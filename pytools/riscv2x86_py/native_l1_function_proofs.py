"""Compiler/build-bound function proofs inside the ORIGINAL project L1 route.

This producer executes only original compiler declaration witnesses. Machine
bytes come from checked original builds/inventory, never a second translator.
Each function is accounted independently. A function theorem cannot discharge
whole-program, runtime-coverage or input-object obligations of a wider scope.
"""
from collections import Counter
from pathlib import Path
import struct

from . import native_captured_deployment as d
from .native_external_providers import checked
from .native_verifier_manifest import current, compare

SCHEMA = 'riscv2x86.original-L1-function-proofs.v1'
CONTRACT_SCHEMA = 'riscv2x86.original-L1-function-entry-contracts.v1'


def _backend_identity():
    import ctypes
    import z3
    from z3 import z3core
    # Pin the library actually loaded by the binding, not a guessed wheel path.
    native = getattr(z3core, '_lib', None)
    if native is None:
        objects = getattr(z3core.Z3_get_version.__defaults__[0].f, '_objects', {})
        candidates = [v for v in objects.values() if isinstance(v, ctypes.CDLL)]
        if len(candidates) != 1: raise ValueError('L1_Z3_LOADED_LIBRARY_IDENTITY_REQUIRED')
        native = candidates[0]
    if not Path(native._name).is_absolute():
        raise ValueError('L1_Z3_LOADED_LIBRARY_IDENTITY_REQUIRED')
    root = Path(z3.__file__).resolve().parent
    return {'available': True, 'version': z3.get_version_string(),
            'packageSources': {str(p.relative_to(root)): d.snapshot(p) for p in sorted(root.rglob('*.py'))},
            'nativeLibrary': d.snapshot(native._name)}


def backend():
    # Optional proof capability: a missing/broken solver must not prevent the
    # original observer and other independent validation jobs from running.
    try:
        return _backend_identity()
    except Exception as exc:
        # Capability discovery only; exceptions from encoding/proving/checking
        # below are not swallowed by this dependency boundary.
        return {'available': False, 'reasonCode': 'L1_SMT_BACKEND_OR_IDENTITY_UNAVAILABLE',
                'errorType': type(exc).__name__}


def object_origin(reference, facts, library_reference=None):
    """A name join alone cannot attach a compiled declaration to linked bytes."""
    from .l1_machine_relation import Unsupported
    d.verify_snapshot(reference)
    from .project_compile_context import read_content
    raw = read_content(reference['path']); elf = d.parse(raw)
    candidates = [r for r in elf['staticSymbols'] if r['defined'] and r['type'] == 2
                  and r['name'] == facts['functionSymbol']]
    if elf['elfType'] != 1 or elf['machine'] != facts['machine'] or len(candidates) != 1:
        raise Unsupported('L1_OBJECT_FUNCTION_ORIGIN_REQUIRED')
    symbol = candidates[0]; index = symbol['sectionIndex']
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    stride, count = struct.unpack_from('<HH', raw, 58)
    if stride != 64 or not 0 < index < count:
        raise Unsupported('L1_OBJECT_EXECUTABLE_REGION_REQUIRED')
    section = struct.unpack_from('<IIQQQQIIQQ', raw, shoff + index * stride)
    start = symbol['value']; size = symbol['size']
    if (section[1] != 1 or not section[2] & 4 or size <= 0
            or start + size > section[5] or section[4] + start + size > len(raw)):
        raise Unsupported('L1_OBJECT_EXECUTABLE_REGION_REQUIRED')
    for n in range(count):
        rel = struct.unpack_from('<IIQQQQIIQQ', raw, shoff + n * stride)
        if rel[1] not in (4, 9) or rel[7] != index: continue
        for offset in range(rel[4], rel[4] + rel[5], rel[9]):
            place = struct.unpack_from('<Q', raw, offset)[0]
            if start <= place < start + size:
                if library_reference is None:
                    raise Unsupported('L1_OBJECT_TO_LINKED_RELOCATION_PROOF_REQUIRED')
                from .l1_link_correspondence import prove as correspondence
                d.verify_snapshot(library_reference)
                certificate=correspondence(raw,symbol,elf,facts,read_content(library_reference['path']))
                return {'object':reference,'library':library_reference,'symbol':symbol,
                        'linkedFunctionSubject':facts['functionSubject'],'correspondence':certificate,
                        'scope':certificate['scope']}
    digest = d.identity(raw[section[4] + start:section[4] + start + size].hex())
    if size != facts['byteSize'] or digest != facts['codeDigest']:
        raise Unsupported('L1_OBJECT_TO_LINKED_CODE_CORRESPONDENCE_REQUIRED')
    return {'object': reference, 'symbol': symbol,
            'linkedFunctionSubject': facts['functionSubject'], 'codeDigest': digest,
            'scope': 'exact-unrelocated-object-to-linked-function-not-runtime-binding'}


def _witness(spec, builds, selected, root, *, run):
    from . import native_original_api as api
    from . import native_project_evaluation as project
    refs = []; valid = True
    for side in ('source', 'target'):
        folder = root / side
        source = root / (side + '.i'); obj = root / (side + '.o')
        expected = Path(builds[side]['input']['path']).read_bytes() + api.witness(selected)
        if run:
            root.mkdir(parents=True, exist_ok=True)
            source.write_bytes(expected)
        if source.read_bytes() != expected:
            raise ValueError('L1_FUNCTION_WITNESS_SOURCE_CHANGED')
        profile = spec['profiles'][side]['compile']
        argv = [profile['compiler']['path'], *profile['flags'], '-c', str(source), '-o', str(obj)]
        if run:
            project.command(argv, profile['directory'], profile['environment'], folder, spec['timeoutSeconds'])
        record = project.validate_execution_record(d.read(folder / 'execution.json'))
        if any(record[k] != v for k, v in {'arguments': argv, 'directory': profile['directory'],
                                           'environment': profile['environment']}.items()):
            raise ValueError('L1_FUNCTION_WITNESS_COMMAND_CHANGED')
        success = record['returnCode'] == 0 and record['failureReason'] is None
        valid &= success
        refs.extend(d.snapshot(p) for p in [source, folder / 'execution.json',
                                          folder / 'stdout.log', folder / 'stderr.log'])
        if success:
            if d.parse(obj.read_bytes())['machine'] != spec['profiles'][side]['machine']:
                raise ValueError('L1_FUNCTION_WITNESS_MACHINE_MISMATCH')
            refs.append(d.snapshot(obj))
    return valid, refs


def _entry_contracts(reference, project_identity, selections):
    if reference is None: return {}
    d.verify_snapshot(reference)
    value = d.read(reference['path'])
    if (set(value) != {'schemaVersion', 'projectEvaluationIdentity', 'functions'}
            or value['schemaVersion'] != CONTRACT_SCHEMA
            or value['projectEvaluationIdentity'] != project_identity
            or not isinstance(value['functions'], list)):
        raise ValueError('L1_FUNCTION_ENTRY_CONTRACTS_PROJECT_OR_SCHEMA_MISMATCH')
    result = {}
    for row in value['functions']:
        if (not isinstance(row, dict) or set(row) != {'functionBindingIdentity', 'objectContract'}
                or row['functionBindingIdentity'] not in selections or row['functionBindingIdentity'] in result):
            raise ValueError('L1_FUNCTION_ENTRY_CONTRACT_BINDING_INVALID')
        result[row['functionBindingIdentity']] = row['objectContract']
    return result



def _capabilities(rows, has_domain):
    """List structural requirements without pretending to prove their absence."""
    result = []
    for row in rows:
        if row.get('facts') is None:
            result.append({'side':row['side'],'machineInventoryAvailable':False,
                           'reasonCodes':row.get('reasonCodes',[])})
            continue
        from .program_machine_inventory import effective_region
        facts = effective_region(row['facts']); control = facts['machineControlPrerequisites']
        result.append({'side':row['side'],'machineInventoryAvailable':True,
            'linearDecodeComplete':facts['linearByteDecodeComplete'],
            'backwardEdgesObserved':sum(e['target'] <= e['source'] for e in control['edges']),
            'callOperationCount':sum(op['opcode'] in ('CALL','CALLIND') for op in facts['controlOperations']),
            'indirectOperationCount':sum(op['opcode'] in ('CALLIND','BRANCHIND') for op in facts['controlOperations']),
            'memoryOperationCount':len(facts['memoryOperations']),
            'entryDomainAvailable':has_domain,
            'objectToLinkedCorrespondenceChecked':False,
            'scope':'capability-requirements-not-semantic-or-caller-proof'})
    return result

def derive(spec_path, inventory_ref, directory, *, run=False, entry_contracts=None, api_request=None, _inventory=None):
    from . import program_machine_inventory as machines
    d.verify_snapshot(inventory_ref)
    inventory = machines.check(inventory_ref['path']) if _inventory is None else _inventory
    if inventory['project'] != d.snapshot(spec_path):
        raise ValueError('L1_FUNCTION_INVENTORY_PROJECT_MISMATCH')
    spec = d.read(inventory['project']['path'])
    if inventory['facts']['projectEvaluationIdentity'] != spec['projectEvaluationIdentity']:
        raise ValueError('L1_FUNCTION_PROJECT_IDENTITY_MISMATCH')
    # The inventory checker has revalidated both original canonical builds.
    builds = {side: d.read(ref['path']) for side, ref in inventory['builds'].items()}
    source_rows = {tuple(r['functionAstPath']): r for r in inventory['facts']['functions'] if r['side'] == 'source'}
    paths = sorted(source_rows)
    if len(paths) > 128: raise ValueError('L1_FUNCTION_PROOF_BUDGET_EXCEEDED')
    selections = {r['functionSelection']['functionBindingIdentity'] for r in source_rows.values()
                  if r['functionSelection'] is not None}
    contracts = _entry_contracts(entry_contracts, spec['projectEvaluationIdentity'], selections)
    api_cases = {}
    if api_request is not None:
        from .l1_api_entry_contracts import derive as derive_api_entries
        selected_by_id = {r['functionSelection']['functionBindingIdentity']:r['functionSelection']
                          for r in source_rows.values() if r['functionSelection'] is not None}
        binding, entries = derive_api_entries(api_request,spec['projectEvaluationIdentity'],selected_by_id)
        if binding not in contracts: api_cases[binding] = entries
    rows = []; witnesses = []
    capability = backend()
    if capability['available']:
        from . import l1_machine_relation as relation
    for index, path in enumerate(paths):
        origin = source_rows[path]
        row = {'functionAstPath': list(path),
               'instanceBindingIdentities': sorted(origin['instanceBindingIdentities']),
               'status': 'inconclusive', 'reasonCodes': [], 'proof': None}
        row['capabilityRequirements'] = _capabilities([r for r in inventory['facts']['functions']
            if r['functionAstPath'] == list(path)],
            bool(origin['functionSelection'] and origin['functionSelection']['functionBindingIdentity'] in (set(contracts)|set(api_cases))))
        selected = origin['functionSelection']
        if selected is None:
            row['reasonCodes'] = [origin['functionSelectionReason']]; rows.append(row); continue
        if not capability['available']:
            row['reasonCodes'] = [capability['reasonCode']]; rows.append(row); continue
        try:
            row['functionBindingIdentity'] = selected['functionBindingIdentity']
            row['interface'] = selected['interface']
            entries = api_cases.get(selected['functionBindingIdentity'])
            object_contract = contracts.get(selected['functionBindingIdentity'])
            row['entryDomainSource'] = 'declared-api-cases' if entries is not None else 'explicit-contract' if object_contract else 'fixed-scalar-ABI'
            if entries is not None:
                for entry in entries: relation.interface_supported(selected['interface'],entry)
            else:
                relation.interface_supported(selected['interface'],object_contract)
            pair = {}
            origins = {}
            for side in ('source', 'target'):
                candidates = [r for r in inventory['facts']['functions']
                              if r['side'] == side and r['functionAstPath'] == list(path)]
                if (len(candidates) != 1 or candidates[0]['facts'] is None
                        or sorted(candidates[0]['instanceBindingIdentities']) != row['instanceBindingIdentities']
                        or candidates[0]['functionSelection'] != selected
                        or candidates[0]['compilerDeclarationIdentity'] != selected['compilerDeclarationIdentity']
                        or candidates[0]['compilerLinkerName'] != selected['name']):
                    raise relation.Unsupported('L1_FUNCTION_MACHINE_DECLARATION_JOIN_REQUIRED')
                pair[side] = machines.effective_region(candidates[0]['facts'])
                origins[side] = object_origin(candidates[0]['object'], pair[side], candidates[0]['library'])
            row['objectOrigins'] = origins
            valid, refs = _witness(spec, builds, selected, Path(directory) / ('function-%06d' % index), run=run)
            witnesses.extend(refs)
            if not valid: raise relation.Unsupported('L1_COMPILER_INTERFACE_WITNESS_UNAVAILABLE')
            if entries is None:
                proof = relation.prove(pair['source'],pair['target'],selected['interface'],object_contract=object_contract)
            else:
                results = [relation.prove(pair['source'],pair['target'],selected['interface'],object_contract=entry)
                           for entry in entries]
                status = ('failed' if any(r['status']=='failed' for r in results) else
                          'verified' if all(r['status']=='verified' for r in results) else 'inconclusive')
                proof = {'schemaVersion':'riscv2x86.l1-declared-case-function-relations.v1',
                    'status':status,'scope':'declared-finite-api-cases-under-valid-ABI-and-object-placement',
                    'entryContract':{'apiRequest':api_request,'caseCount':len(entries),
                                     'callerPreconditionsDischarged':False},
                    'caseResults':results,'allDeclaredCasesProved':all(r['status']=='verified' for r in results),
                    'allInputBitPatternsChecked':False,'programEquivalenceProved':False,'semanticApproval':False,
                    'reasonCodes':sorted({c for r in results for c in r['reasonCodes']})}
                proof['relationIdentity'] = d.identity(proof)
            row.update(proof=proof, status=proof['status'], reasonCodes=proof['reasonCodes'],
                       machineSubjects={side: pair[side]['functionSubject'] for side in pair})
        except relation.Unsupported as exc:
            # Unsupported typed declarations are an accounted function, not
            # permission to omit the function or stop independent proof jobs.
            row['reasonCodes'] = [str(exc)]
        rows.append(row)
    return {'project': inventory['project'], 'machineInventory': inventory_ref,
            'builds': inventory['builds'], 'directory': str(Path(directory).resolve()),
            'functions': rows, 'statusCounts': dict(sorted(Counter(r['status'] for r in rows).items())),
            'compilerWitnessArtifacts': witnesses,
            'allEditedFunctionOwnersAccounted': len(rows) == len(paths),
            'allEditedFunctionsProved': bool(rows) and all(r['status'] == 'verified' for r in rows),
            'scope': 'compiler-bound-integer-function-theorems-not-whole-program-or-runtime-coverage',
            **({'entryContracts': entry_contracts} if entry_contracts is not None else {}),
            **({'apiEntryRequest':api_request} if api_request is not None else {}),
            'programEquivalenceProved': False, 'semanticApproval': False}


def acquire(spec_path, inventory_ref, output, *, entry_contracts=None, api_request=None):
    from .native_project_evaluation import write
    path = Path(output).resolve()
    if path.exists() or path.is_symlink(): raise FileExistsError(str(path))
    directory = path.parent / 'l1-function-witnesses'
    value = d.seal({'schemaVersion': SCHEMA, 'verifier': current(), 'backend': backend(),
                    **derive(spec_path, inventory_ref, directory, run=True, entry_contracts=entry_contracts, api_request=api_request)}, 'functionProofsIdentity')
    write(path, value)
    check(path)
    return d.snapshot(path)


def check(path):
    # Each public check owns a fresh dependency traversal.
    return _check(path)


def _check(path, *, _inventory=None):
    # Private handoff from inspect_details after its inventory checker ran in
    # this same call. No validator result persists in a cache/session.
    value = d.read(path); checked(value, 'functionProofsIdentity')
    compare(value['verifier'], current())
    if value['schemaVersion'] != SCHEMA or value['backend'] != backend():
        raise ValueError('L1_FUNCTION_PROOF_BACKEND_CHANGED')
    if value['directory'] != str(Path(path).resolve().parent / 'l1-function-witnesses'):
        raise ValueError('L1_FUNCTION_PROOF_DIRECTORY_MISMATCH')
    for ref in value['compilerWitnessArtifacts']: d.verify_snapshot(ref)
    expected = d.seal({'schemaVersion': SCHEMA, 'verifier': current(), 'backend': backend(),
        **derive(value['project']['path'], value['machineInventory'], value['directory'],
                 entry_contracts=value.get('entryContracts'), api_request=value.get('apiEntryRequest'), _inventory=_inventory)},
        'functionProofsIdentity')
    if value != expected: raise ValueError('L1_FUNCTION_PROOF_REDERIVATION_MISMATCH')
    return value

# Public readback owns a fresh, bounded verifier-source check.
from .verification_boundary import readonly_check as _readonly_check
check = _readonly_check(check)
