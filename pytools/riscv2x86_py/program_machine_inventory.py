"""Bounded SLEIGH instruction inventories, not an ABI or execution proof.

Linear decoding covers a sized ELF function's bytes, including unreachable
instructions and padding. P-code facts describe the pinned decoder's model;
they do not establish a complete CFG, input locations, legal accesses or calls.
"""
from collections import Counter
from pathlib import Path
import struct
import hashlib
import json

from .verification_session import measured, span, pure, ContentBytes, pure_reuse_enabled
from . import native_captured_deployment as d

LANGUAGES = {62: 'x86:LE:64:default', 243: 'RISCV:LE:64:RV64GC'}
MAX_BYTES = 65536
MAX_OPS = 100000


def decoder(machine):
    import importlib
    import pypcode
    if machine not in LANGUAGES: raise ValueError('MACHINE_INVENTORY_ARCHITECTURE_UNSUPPORTED')
    backend = importlib.import_module(pypcode.Context.__mro__[1].__module__)
    language = pypcode.Context(LANGUAGES[machine]).language
    return {'language': LANGUAGES[machine], 'version': pypcode.__version__,
            'extension': d.snapshot(backend.__file__), 'adapter': d.snapshot(pypcode.__file__),
            'sleigh': d.snapshot(language.slafile_path), 'processorSpec': d.snapshot(language.pspec_path)}


def symbol_subject(image_digest, record):
    return {'imageDigest': image_digest, 'symbol': dict(record)}


def _select_symbol(raw, elf, symbol, subject):
    entries = elf['staticSymbols'] + elf['dynamicSymbols']
    if subject is not None:
        if symbol is not None or not isinstance(subject, dict) or set(subject) != {'imageDigest', 'symbol'}:
            raise ValueError('MACHINE_FUNCTION_SUBJECT_INVALID')
        if subject['imageDigest'] != 'sha256:' + hashlib.sha256(raw).hexdigest():
            raise ValueError('MACHINE_FUNCTION_SUBJECT_IMAGE_MISMATCH')
        ref = subject['symbol']
        if not isinstance(ref, dict) or any(type(ref.get(k)) is not int for k in ('tableIndex', 'entryIndex')):
            raise ValueError('MACHINE_FUNCTION_SUBJECT_SYMBOL_INVALID')
        rows = [s for s in entries if s['tableIndex'] == ref['tableIndex'] and s['entryIndex'] == ref['entryIndex']]
        if len(rows) != 1 or d.identity(rows[0]) != d.identity(ref):
            raise ValueError('MACHINE_FUNCTION_SUBJECT_SYMBOL_MISMATCH')
        selected = rows[0]
        if not selected['defined'] or selected['type'] != 2 or selected['size'] <= 0:
            raise ValueError('MACHINE_FUNCTION_SUBJECT_SIZED_DEFINITION_REQUIRED')
        return selected
    rows = [s for s in entries if s['name'] == symbol and s['defined'] and s['type'] == 2 and s['size'] > 0]
    matches = {(s['value'], s['size'], s['sectionIndex']) for s in rows}
    if len(matches) != 1:
        raise ValueError('MACHINE_INVENTORY_UNIQUE_SIZED_SYMBOL_REQUIRED')
    return min(rows, key=lambda s: (s['tableIndex'], s['entryIndex']))


def function_region(raw, symbol=None, *, subject=None):
    elf = d.parse(raw, readonly=True)
    if elf['machine'] not in LANGUAGES or elf['elfType'] not in (2, 3):
        raise ValueError('MACHINE_INVENTORY_LINKED_RV64_OR_AMD64_REQUIRED')
    selected = _select_symbol(raw, elf, symbol, subject)
    address, size, section = (selected[k] for k in ('value', 'size', 'sectionIndex'))
    if size > MAX_BYTES: raise ValueError('MACHINE_INVENTORY_FUNCTION_BUDGET_EXCEEDED')
    shoff = struct.unpack_from('<Q', raw, 40)[0]; stride, count = struct.unpack_from('<HH', raw, 58)
    if stride != 64 or not 0 < section < count: raise ValueError('MACHINE_INVENTORY_SECTION_REQUIRED')
    _, kind, flags, vaddr, offset, extent, *_ = struct.unpack_from('<IIQQQQIIQQ', raw, shoff + stride * section)
    start = offset + address - vaddr
    if (kind != 1 or not flags & 4 or address < vaddr or address + size > vaddr + extent
            or start < 0 or start + size > len(raw)):
        raise ValueError('MACHINE_INVENTORY_EXECUTABLE_FILE_RANGE_REQUIRED')
    return elf, address, raw[start:start + size]



def _rv_instruction_bytes(prefix):
    """RV64GC parcel width, not a second decoder or instruction semantics."""
    if len(prefix) < 2:
        return 2
    half = int.from_bytes(prefix[:2], 'little')
    if half & 3 != 3:
        return 2
    return 4 if half & 31 != 31 else None  # long encodings outside RV64GC


def _extent_evidence(raw, elf, selected, address, code):
    """Explain contradictory st_size using image bytes, without widening code."""
    index = selected['sectionIndex']
    shoff = struct.unpack_from('<Q', raw, 40)[0]
    _, _, _, base, offset, extent, *_ = struct.unpack_from('<IIQQQQIIQQ', raw, shoff + 64 * index)
    end = address + len(code)
    candidates = sorted({s['value'] for s in elf['staticSymbols'] + elf['dynamicSymbols']
                         if s['defined'] and s['type'] == 2 and s['sectionIndex'] == index
                         and address < s['value'] < base + extent})
    following = candidates[0] if candidates else None
    tail = offset + end - base
    return {'declaredRange': [address, end], 'sectionIndex': index,
            'fileBackedExecutableSectionRange': [base, base + extent],
            'nextDeclaredFunctionEntry': following,
            'bytesAfterDeclaredEnd': raw[tail:min(tail + 16, offset + extent)].hex(),
            'declaredEndIsNextFunctionEntry': end == following,
            'codeRegionExtended': False, 'functionExtentVerified': False,
            'scope': 'bounded-image-range-witness-not-authority-to-extend-or-truncate-a-function'}



def _decode_region(code, address, machine):
    import pypcode
    ctx = pypcode.Context(LANGUAGES[machine])
    def var(v):
        return {'space': v.space.name, 'offset': v.offset, 'size': v.size,
                'registerName': v.getRegisterName() if v.space.name == 'register' else None}
    cursor = 0; rows = []; total_ops = 0; gaps = []; counts = Counter()
    while cursor < len(code):
        # Neither supported ISA has delay slots. AMD64 instructions are at
        # most 15 bytes and RV64GC instructions at most 4. A bounded window
        # avoids copying the entire remaining function for every instruction.
        window = code[cursor:cursor + 16]
        if machine == 243:
            needed = _rv_instruction_bytes(window)
            if needed is not None and len(window) < needed:
                gaps.append({'reasonCode': 'MACHINE_DECLARED_RANGE_TRUNCATES_INSTRUCTION',
                             'address': address + cursor, 'requiredBytes': needed,
                             'availableBytes': len(window)})
                break
        try:
            with span('program_machine_inventory.sleigh-translate'):
                translated = ctx.translate(window, base_address=address + cursor,
                                           max_bytes=len(window), max_instructions=1)
        except (pypcode.BadDataError, pypcode.UnimplError, pypcode.LowlevelError):
            gaps.append({'reasonCode': 'MACHINE_INSTRUCTION_DECODE_UNAVAILABLE', 'address': address + cursor})
            break
        ops = list(translated.ops)
        marks = [op for op in ops if op.opcode.name == 'IMARK']
        if (len(marks) != 1 or len(marks[0].inputs) != 1
                or marks[0].inputs[0].offset != address + cursor
                or not 0 < marks[0].inputs[0].size <= min(len(window), 15 if machine == 62 else 4)):
            gaps.append({'reasonCode': 'MACHINE_SINGLE_INSTRUCTION_BOUNDARY_UNPROVEN', 'address': address + cursor})
            break
        if total_ops + len(ops) > MAX_OPS:
            gaps.append({'reasonCode': 'MACHINE_PCODE_BUDGET_EXCEEDED', 'address': address + cursor}); break
        size = marks[0].inputs[0].size; semantics = []
        for op in ops:
            name = op.opcode.name
            if name == 'IMARK': continue
            inputs = [{'addressSpace': v.getSpaceFromConst().name} if name in ('LOAD', 'STORE') and i == 0
                      else var(v) for i, v in enumerate(op.inputs)]
            semantics.append({'opcode': name, 'output': var(op.output) if op.output else None, 'inputs': inputs})
            counts[name] += 1
        rows.append({'address': address + cursor, 'size': size, 'bytes': code[cursor:cursor + size].hex(),
                     'structuredPcode': semantics})
        total_ops += len(ops); cursor += size
    memory = []; control = []
    for ins in rows:
        for index, op in enumerate(ins['structuredPcode']):
            ref = {'instructionAddress': ins['address'], 'pcodeIndex': index, **op}
            if op['opcode'] in ('LOAD', 'STORE'): memory.append(ref)
            if op['opcode'] in ('CALL', 'CALLIND', 'BRANCH', 'CBRANCH', 'BRANCHIND', 'RETURN', 'CALLOTHER'):
                control.append(ref)
    stack = getattr(ctx, 'registers', {}).get('RSP' if machine == 62 else 'sp')
    return ctx, rows, cursor, gaps, counts, memory, control, var(stack) if stack is not None else None


def conditional_ecall_return_diagnostics(raw, machine, instructions, address, end, complete,
                                        memory, control, *, stack_register=None, other_entries=()):
    """Explore post-ecall paths while retaining unresolved effects and clobbers."""
    from .program_machine_cfg import analyze

    cfg = analyze(instructions, address, end, machine, decode_complete=complete,
                  stack_register=stack_register, other_entries=other_entries,
                  _image=raw, _explore_ecall_returns=True)
    reached = {tuple(row['node']) for row in cfg['nodes'] if row['reachable']}
    return {'controlFlow': cfg,
            'reachableMemoryOperations': [op for op in memory
                                          if (op['instructionAddress'], op['pcodeIndex']) in reached],
            'reachableControlOperations': [op for op in control
                                           if (op['instructionAddress'], op['pcodeIndex']) in reached],
            'effectsProved': False,
            'scope': 'conditional-return-exploration-without-syscall-effects'}


def mapped_entry_diagnostics(raw, address):
    """Analyze a mapped interval capped at the next symbol entry."""
    from .program_machine_image import produce
    from .program_machine_cfg import analyze

    image = produce(raw)
    elf = image.elf
    first = image.mapping(address, 1, execute=True)
    if first is None or (elf['machine'] == 243 and address % 2):
        raise ValueError('MACHINE_INTERNAL_ENTRY_MAPPING_REQUIRED')
    end = min((row['value'] for row in elf['staticSymbols'] + elf['dynamicSymbols']
               if row['defined'] and row['type'] in (2, 10)
               and row['sectionIndex'] == first['sectionIndex']
               and row['value'] > address), default=None)
    if end is None or end - address > MAX_BYTES:
        raise ValueError('MACHINE_INTERNAL_ENTRY_CANDIDATE_END_REQUIRED')
    mapping = image.mapping(address, end - address, execute=True)
    if mapping is None:
        raise ValueError('MACHINE_INTERNAL_ENTRY_RANGE_UNMAPPED')
    offset = mapping['fileOffset']
    code = image.raw[offset:offset + end - address]
    _, rows, cursor, gaps, _, memory, control, stack = _decode_region(code, address, elf['machine'])
    complete = cursor == len(code)
    cfg = analyze(rows, address, end, elf['machine'], decode_complete=complete,
                  stack_register=stack, _image=image.raw)
    reachable = set(cfg['reachableInstructionAddresses'])
    return {'providerDigest': image.digest, 'range': [address, end], 'mapping': mapping,
            'candidateEndBasis': 'next-declared-entry-in-executable-section',
            'codeDigest': d.identity(code.hex()), 'linearByteDecodeComplete': complete,
            'gaps': gaps, 'instructions': rows, 'controlFlow': cfg,
            'conditionalEcallReturnDiagnostics': conditional_ecall_return_diagnostics(
                image.raw, elf['machine'], rows, address, end, complete, memory, control,
                stack_register=stack),
            'reachableMemoryOperations': [op for op in memory if op['instructionAddress'] in reachable],
            'reachableControlOperations': [op for op in control if op['instructionAddress'] in reachable],
            'functionExtentVerified': False, 'effectsProved': False}


@measured('program_machine_inventory.derive')
def _derive_declared_region(raw, symbol=None, *, subject=None, _code_end=None):
    elf, address, code = function_region(raw, symbol, subject=subject)
    selected = _select_symbol(raw, elf, symbol, subject)
    if elf['machine'] == 243 and address % 2:
        raise ValueError('MACHINE_INVENTORY_INSTRUCTION_ALIGNMENT_REQUIRED')
    declared_code = code
    if _code_end is not None:
        from .program_machine_image import produce
        image = produce(raw)
        mapping = image.mapping(address, _code_end - address, execute=True)
        barriers = [r['value'] for r in elf['staticSymbols'] + elf['dynamicSymbols']
                    if r['defined'] and r['type'] in (2, 10) and r['value'] > address]
        if (mapping is None or _code_end <= address + len(code) or _code_end - address > MAX_BYTES
                or any(value < _code_end for value in barriers)):
            raise ValueError('MACHINE_REGION_MAPPED_PREFIX_REQUIRED')
        start = mapping['fileOffset']
        code = raw[start:start + _code_end - address]
    ctx, rows, cursor, gaps, counts, memory, control, stack = _decode_region(code, address, elf['machine'])
    # A positive linear decode does not validate the symbol's extent. In
    # particular, some linked RV symbols retain stale st_size after relaxation.
    # Do not silently extend to the next symbol or truncate a branch target.
    starts = {r['address'] for r in rows}; transfers = []
    from .program_machine_transfers import catalogue
    external = catalogue(raw, elf, control, address, address + len(code), ctx)
    external_by_address = {row['entryAddress']: row for row in external}
    other_entries = {s['value'] for s in elf['staticSymbols'] if s['defined'] and s['type'] == 2
                     and s['value'] != address}
    for op in control:
        if op['opcode'] not in ('BRANCH', 'CBRANCH') or not op['inputs']: continue
        target = op['inputs'][0]
        if target.get('space') != 'ram': continue  # p-code-local const branches are not machine addresses
        dest = target['offset']; kind = 'within-decoded-symbol'
        if dest not in starts:
            if address <= dest < address + len(code):
                kind = 'not-an-instruction-boundary'
            elif external_by_address.get(dest, {}).get('staticTargetIdentityChecked'):
                kind = 'external-function-entry-not-a-proved-tail-call'
            else:
                kind = 'outside-declared-function'
            # Only an interior conflict, or a conditional edge outside the
            # extent with no known external target, contradicts this boundary.
            # Unknown unconditional exits require target/effect proof instead.
            if (kind == 'not-an-instruction-boundary' or
                    kind == 'outside-declared-function' and op['opcode'] == 'CBRANCH'):
                gaps.append({'reasonCode': 'MACHINE_FUNCTION_BOUNDARY_CONTRADICTED',
                             'instructionAddress': op['instructionAddress'], 'targetAddress': dest,
                             'disposition': kind})
        transfers.append({'instructionAddress': op['instructionAddress'], 'targetAddress': dest,
                          'disposition': kind})
    from .program_machine_cfg import analyze
    control_facts = analyze(rows, address, address + len(code), elf['machine'],
                      decode_complete=cursor == len(code), other_entries=other_entries,
                      stack_register=stack,
                      external_transfers=external_by_address, _image=raw)
    from .program_machine_call_contracts import register_model
    return {'functionSymbol': selected['name'],
            'functionSubject': symbol_subject('sha256:' + hashlib.sha256(raw).hexdigest(), selected),
            'machine': elf['machine'], 'language': LANGUAGES[elf['machine']],
            'machineRegisterModel': register_model(ctx, elf['machine']),
            'virtualAddress': address, 'byteSize': len(code), 'codeDigest': d.identity(code.hex()),
            'decodedByteCount': cursor, 'linearByteDecodeComplete': cursor == len(code),
            'instructions': rows, 'opcodeCounts': dict(sorted(counts.items())),
            'memoryOperations': memory, 'controlOperations': control,
            'directBranchBoundaryObservations': transfers,
            'externalTransferIdentities': external,
            'otherFunctionEntriesInRegion': sorted(e for e in other_entries if address <= e < address + len(code)),
            'machineControlPrerequisites': control_facts,
            'declaredFunctionBoundaryContradicted': any(g['reasonCode'] == 'MACHINE_FUNCTION_BOUNDARY_CONTRADICTED' for g in gaps),
            'functionExtentVerified': False,
            'extentEvidence': _extent_evidence(raw, elf, selected, address, declared_code),
            'relocations': [r for r in elf['relocations'] if address <= r['offset'] < address + len(code)],
            'failureByteWindows': [
                {'address': location, 'bytes': code[location-address:location-address+16].hex()}
                for gap in gaps for location in [gap.get('address', gap.get('instructionAddress'))]
                if type(location) is int and address <= location < address + len(code)],
            'gaps': gaps, 'controlFlowGraphVerified': False, 'machineAbiClosureVerified': False,
            'legalObjectDomainVerified': False, 'candidateInstructionExecutionCoverageVerified': False,
            'scope': 'linear-sized-function-bytes-and-decoder-pcode-not-reachability-or-program-proof'}



MAX_REGION_ATTEMPTS = 32
MAX_REGION_EXTRA_BYTES = 512


def effective_region(facts):
    """Only fresh producers call this; public receipts rederive the selection."""
    return facts.get('machineRegionAnalysis') or facts


def _structural_region_closed(facts):
    if not facts['linearByteDecodeComplete'] or facts['gaps']:
        return False
    pending_calls = {'MACHINE_CFG_CALL_EFFECT_CONTRACT_REQUIRED',
                     'MACHINE_CFG_EXTERNAL_TRANSFER_CONTRACT_REQUIRED',
                     'MACHINE_CFG_TERMINAL_CALL_RETURN_CONTRACT_REQUIRED'}
    control = facts['machineControlPrerequisites']
    if set(control['reasonCodes']) - pending_calls:
        return False
    starts = {r['address'] for r in facts['instructions']}
    external = {r['entryAddress']: r for r in facts['externalTransferIdentities']}
    for op in facts['controlOperations']:
        if op['opcode'] in ('BRANCH', 'CBRANCH') and op['inputs']:
            target = op['inputs'][0]
            if target.get('space') == 'ram' and target['offset'] not in starts:
                if not external.get(target['offset'], {}).get('staticTargetIdentityChecked'):
                    return False
    return True


def _derive_region(raw, symbol=None, *, subject=None):
    """Preserve declared bytes; separately prove a mapped normal-flow region.

    A symbol's st_size is provenance, not a hardware execution boundary.
    Expansion stops on structural closure of ALL retained paths, not on a
    mnemonic or the first return, and never crosses another function entry.
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError('MACHINE_IMAGE_BYTES_REQUIRED')
    raw = bytes(raw)
    facts = _derive_declared_region(raw, symbol, subject=subject)
    reasons = set(facts['machineControlPrerequisites']['reasonCodes'])
    eligible = ('MACHINE_CFG_REGION_FALLTHROUGH' in reasons or any(
        g['reasonCode'] in ('MACHINE_DECLARED_RANGE_TRUNCATES_INSTRUCTION',
                           'MACHINE_FUNCTION_BOUNDARY_CONTRADICTED') for g in facts['gaps']))
    if not eligible or any(g['reasonCode'] == 'MACHINE_PCODE_BUDGET_EXCEEDED' for g in facts['gaps']):
        return facts
    from .program_machine_image import produce
    image = produce(raw); begin = facts['virtualAddress']; declared_end = begin + facts['byteSize']
    ceiling = image.executable_limit(begin)
    if ceiling is None:
        facts['machineRegionAttempt'] = {'status': 'mapped-executable-region-unavailable'}
        return facts
    others = [r['value'] for r in image.elf['staticSymbols'] + image.elf['dynamicSymbols']
              if r['defined'] and r['type'] in (2, 10) and r['value'] > begin]
    ceiling = min([ceiling, begin + MAX_BYTES, declared_end + MAX_REGION_EXTRA_BYTES, *others])
    stride = 2 if facts['machine'] == 243 else 1
    tried = []
    first_end = declared_end + stride - declared_end % stride
    for end in range(first_end, ceiling + 1, stride):
        if len(tried) >= MAX_REGION_ATTEMPTS:
            break
        tried.append(end)
        candidate = _derive_declared_region(raw, subject=facts['functionSubject'], _code_end=end)
        if not _structural_region_closed(candidate):
            continue
        evidence = {'imageDigest': image.digest, 'functionSubject': facts['functionSubject'],
                    'declaredRange': [begin, declared_end], 'machineRange': [begin, end],
                    'mapping': image.mapping(begin, end - begin, execute=True),
                    'allRetainedNormalEdgesBoundedOrExplicitCallExits': True,
                    'functionExtentVerified': False, 'runtimeExecutionVerified': False,
                    'scope': 'mapped-entry-region-not-symbol-size-repair-or-full-ABI'}
        evidence['regionIdentity'] = d.identity(evidence)
        candidate['machineRegionEvidence'] = evidence
        candidate['declaredRegionGaps'] = facts['gaps']
        candidate['declaredExtentEvidence'] = facts['extentEvidence']
        facts['machineRegionAnalysis'] = candidate
        facts['machineRegionAttempt'] = {'status': 'structurally-closed-mapped-region',
                                        'candidateEnds': tried, 'regionIdentity': evidence['regionIdentity']}
        return facts
    facts['machineRegionAttempt'] = {'status': 'normal-region-closure-unproved', 'candidateEnds': tried,
                                    'guardEnd': ceiling, 'attemptBudget': MAX_REGION_ATTEMPTS}
    return facts


def _derive_interprocedural(raw, symbol):
    """Recompute bounded child frame lemmas, then consume them in the SAME CFG."""
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError('MACHINE_IMAGE_BYTES_REQUIRED')
    raw = bytes(raw)
    facts = _derive_region(raw, symbol)
    from .program_machine_call_contracts import derive as contracts
    graph, context = contracts(raw, facts, _derive_region)
    facts['derivedCallContracts'] = graph
    from .program_machine_cfg import analyze
    analyzed = effective_region(facts)
    facts['analysisCodeDigest'] = analyzed['codeDigest']
    model = analyzed['machineRegisterModel']
    stack = next((r for r in model['registers'] if r['registerName'] == model['stackName']), None) if model else None
    facts['machineControlPrerequisites'] = analyze(
        analyzed['instructions'], analyzed['virtualAddress'], analyzed['virtualAddress'] + analyzed['byteSize'], analyzed['machine'],
        decode_complete=analyzed['linearByteDecodeComplete'], stack_register=stack,
        other_entries=analyzed['otherFunctionEntriesInRegion'],
        external_transfers={t['entryAddress']: t for t in analyzed['externalTransferIdentities']},
        _contracts=context, _image=raw)
    return facts


@measured('program_machine_inventory.interprocedural')
def derive(raw, symbol):
    """Reuse only a pure byte/decoder derivation, never a receipt check.

    Readback still validates live project/build artifacts. The decoder files
    are freshly hashed on every invocation and checked again after derivation.
    Mutable result ownership is isolated by verification_session.pure().
    """
    if not isinstance(raw, (bytes, bytearray, memoryview)):
        raise ValueError('MACHINE_IMAGE_BYTES_REQUIRED')
    # Without a cache there is no reuse boundary to key. Preserve the original
    # direct derivation, including callers using a callable decoder adapter.
    # An adapter without the ordinary Context class cannot supply our pinned
    # decoder descriptor, so it also takes the original uncached route.
    import pypcode
    if not pure_reuse_enabled() or not isinstance(pypcode.Context, type):
        return _derive_interprocedural(bytes(raw), symbol)
    content = ContentBytes(bytes(raw))
    machine = d.parse(content, readonly=True)['machine']
    backend = decoder(machine)
    from . import program_machine_call_contracts, program_machine_cfg, program_machine_indirect
    from . import program_machine_image, program_machine_transfers
    modules = (program_machine_call_contracts, program_machine_cfg, program_machine_indirect,
               program_machine_image, program_machine_transfers)
    policy = {name: globals()[name] for name in
              ('MAX_BYTES', 'MAX_OPS', 'MAX_REGION_ATTEMPTS', 'MAX_REGION_EXTRA_BYTES')}
    policy['languages'] = LANGUAGES
    policy['dependencies'] = {module.__name__: {name: value for name, value in vars(module).items()
        if name.startswith('MAX_') and type(value) is int} for module in modules}
    # Cache serialized pure facts. Generic deepcopy/recursive cache sizing of
    # the large P-code/CFG graph can cost more than decoding it. JSON decoding
    # is a bounded native operation and gives every caller an owned graph.
    payload = pure('original-machine-interprocedural-facts.v2',
                   (content, d.identity(backend), d.identity(policy), symbol),
                   lambda: json.dumps(_derive_interprocedural(content.raw, symbol), separators=(',', ':')))
    result = json.loads(payload)
    if decoder(machine) != backend:
        raise ValueError('MACHINE_DECODER_CHANGED_DURING_DERIVATION')
    return result


@measured('program_machine_inventory.project_facts')
def project_facts(spec_path, builds):
    """Select symbols from compiler AST owners of exact ORIGINAL edits."""
    from . import native_original_applicability as applicability
    from .compiler_native_instance_binding import _nodes
    spec, ast, records, input_bytes, data_model = applicability.context(spec_path)
    nodes = {tuple(path): node for node, path, _ in _nodes(ast)}
    owners = {}
    for record in records:
        path = tuple(record['functionAstPath'] or ())
        owners.setdefault(path, []).append(record['instanceBindingIdentity'])
    rows = []; decoders = {}
    from .program_machine_call_declarations import observations, attach
    for path, instances in sorted(owners.items()):
        node = nodes.get(path, {}); symbol = node.get('mangledName')
        call_declarations = observations(ast, path, spec['projectEvaluationIdentity'])
        # Export the original compiler-owned interface while its checked AST
        # is already present. Downstream proof consumers do not re-run an
        # unrelated name/type join or recursively reacquire the same context.
        from .native_original_api import selection
        function_selection = None; selection_reason = None
        try:
            function_selection = selection(ast, records, input_bytes, data_model, list(path), allow_internal=True)
        except ValueError as exc:
            selection_reason = str(exc)
        for side in ('source', 'target'):
            build = builds[side]; library = build['library']; obj = build['object']
            for ref in (library, obj): d.verify_snapshot(ref)
            machine = spec['profiles'][side]['machine']
            row = {'side': side, 'functionAstPath': list(path), 'instanceBindingIdentities': instances,
                   'compilerDeclarationIdentity': node.get('id'), 'compilerLinkerName': symbol,
                   'functionSelection': function_selection, 'functionSelectionReason': selection_reason,
                   'library': library, 'object': obj, 'facts': None, 'reasonCodes': []}
            if node.get('kind') != 'FunctionDecl' or not isinstance(symbol, str) or not symbol:
                row['reasonCodes'].append('COMPILER_EXPLICIT_LINKER_NAME_REQUIRED')
            else:
                object_elf = d.parse(Path(obj['path']).read_bytes())
                definitions = [s for s in object_elf['staticSymbols'] if s['name'] == symbol and s['defined'] and s['type'] == 2]
                if object_elf['machine'] != machine or len(definitions) != 1:
                    row['reasonCodes'].append('OBJECT_FUNCTION_SYMBOL_JOIN_UNAVAILABLE')
                else:
                    try:
                        raw = Path(library['path']).read_bytes()
                        if d.parse(raw)['machine'] != machine: raise ValueError('MACHINE_BUILD_ARCHITECTURE_MISMATCH')
                        row['facts'] = derive(raw, symbol)
                        attach(row['facts'], call_declarations)
                        if not row['facts']['linearByteDecodeComplete']:
                            row['reasonCodes'].append('MACHINE_LINEAR_DECODE_INCOMPLETE')
                        row['reasonCodes'].extend(sorted({g['reasonCode'] for g in row['facts']['gaps']}))
                        if machine not in decoders: decoders[machine] = decoder(machine)
                    except ValueError as exc:
                        row['reasonCodes'].append(str(exc))
            for ref in (library, obj): d.verify_snapshot(ref)
            rows.append(row)
    return {'schemaVersion': 'riscv2x86.original-project-machine-inventory.v1',
            'projectEvaluationIdentity': spec['projectEvaluationIdentity'],
            'decoders': {str(k): v for k, v in sorted(decoders.items())}, 'functions': rows,
            'machineAbiClosureVerified': False, 'legalObjectDomainVerified': False,
            'canonicalInstructionCoverageVerified': False, 'semanticApproval': False,
            'scope': 'compiler-name-to-current-object-library-symbol-metadata-not-instance-machine-region-map'}


def checked_builds(spec_path, references):
    from . import native_project_evaluation as project
    from .translation_validation import ProgramArtifact
    spec = project.check(spec_path); builds = {}
    if set(references) != {'source', 'target'}: raise ValueError('MACHINE_BOTH_PROJECT_BUILDS_REQUIRED')
    for side, ref in references.items():
        d.verify_snapshot(ref); row = d.read(ref['path']); program = row['program']
        artifact = ProgramArtifact(side, program['path'], 'executable', program['digest'])
        builds[side] = project.build_record(artifact, spec, side)
        expected = Path(program['path']).parent / (Path(program['path']).name + '.project') / 'result.json'
        if d.snapshot(expected) != ref: raise ValueError('MACHINE_PROJECT_BUILD_RECORD_LOCATION_MISMATCH')
    return builds


def acquire(spec_path, builds, output):
    from .native_verifier_manifest import current
    from .project_acquisition import publish_checked
    references = {side: d.snapshot(Path(row['program']['path']).parent /
                   (Path(row['program']['path']).name + '.project') / 'result.json') for side, row in builds.items()}
    checked = checked_builds(spec_path, references)
    if checked != builds: raise ValueError('MACHINE_PROJECT_BUILD_RECORD_MISMATCH')
    value = d.seal({'schemaVersion': 'riscv2x86.original-machine-inventory-evidence.v1',
                    'project': d.snapshot(spec_path), 'builds': references, 'verifier': current(),
                    'facts': project_facts(spec_path, checked), 'semanticApproval': False,
                    'productionAcceptanceComplete': False}, 'machineInventoryIdentity')
    publish_checked(Path(output), value, check)
    return value


@measured('program_machine_inventory.check')
def check(path):
    from .native_verifier_manifest import current, compare
    from .native_external_providers import checked
    value = d.read(path); checked(value, 'machineInventoryIdentity'); compare(value['verifier'], current())
    d.verify_snapshot(value['project'])
    builds = checked_builds(value['project']['path'], value['builds'])
    expected = d.seal({'schemaVersion': 'riscv2x86.original-machine-inventory-evidence.v1',
                       'project': value['project'], 'builds': value['builds'], 'verifier': current(),
                       'facts': project_facts(value['project']['path'], builds), 'semanticApproval': False,
                       'productionAcceptanceComplete': False}, 'machineInventoryIdentity')
    if value != expected: raise ValueError('MACHINE_INVENTORY_REDERIVATION_MISMATCH')
    return value

# Public readback owns a fresh, bounded verifier-source check.
from .verification_boundary import readonly_check as _readonly_check
check = _readonly_check(check)
