"""Bounded single-thread L3. Rebuild the region and consume raw callbacks on replay."""
import json
import tempfile
from pathlib import Path

from . import l3_control_backend as control, l3_atomic_backend as amo, l3_lrsc_backend as lrsc
from . import l3_projection_measurement as projection, local_rmw_probe as rmw
from .l3_local_observation import check_trace
from .l3_local_region import instructions, window
from .l3_projection_window import compare
from .l3_trace_support import Elf, digest, identity, require_json_match, run
from .l3_control_route import close_dimensions
from .l3_route_prerequisites import route_scope, replay_scope
from .l3_intent_requirements import parse_l3_requirement_manifest
from .l3_execution_context import L3ExecutionContext
from .translation_validation import (ValidationLayerResult, ValidationLevel, ValidationProfile,
                                      program_artifact_from_dict, translation_artifact_from_dict)
from .validation_status import ValidationStatus

SCHEMA = 'riscv2x86.bound-local-observation.v1'
LIMITS = ['finite-inputs', 'logical-local-object-only', 'no-concurrency-or-physical-claims']
FAMILIES = {'projection': control, 'local-atomic': amo, 'local-lrsc': lrsc}


def need(ok, message):
    if not ok:
        raise ValueError('L3_LOCAL_' + message)


def resolve(inputs, artifact, req):
    from .l2_compiler_interface import _check_edit, load_candidate_artifact_manifest, load_translation_attempt_archive
    from .mechanism_route_checks import compiler_bound_findings
    from .l3_intent_ingress import validate_receipt
    from .l3_discovery import analyze, POLICY
    from .l3_atomic_spec import spec
    source, target, report = (Path(inputs[k]) for k in ('source','target','report'))
    findings, snapshot = compiler_bound_findings(source, report)
    functions = snapshot['functions']
    f, = [v for v in findings if v['fragment']['id'] == artifact.fragment_id]
    fid = f['fragment']['compilerFragmentAuthority']['functionIdentity']
    fn, = [v for v in functions if v['functionId'] == fid]
    need(sum(v['fragment']['compilerFragmentAuthority']['functionIdentity'] == fid
             for v in findings) == 1, 'AMBIGUOUS_FUNCTION')
    from .automatic_batch_cli import inspect_entry_points
    _, fresh = inspect_entry_points(source, clang=inputs['clang'], translation_only=True)
    rebuilt, = [v for v in fresh if v['functionId']==fid]
    for key in ('compilerLocalRmwScope','compilerMemoryCallSignature','l2OperandBoundary'):
        require_json_match(rebuilt.get(key),fn.get(key),'L3_LOCAL_COMPILER_FACT:'+key)
    work = report.parents[1]
    manifest = load_candidate_artifact_manifest(work/'candidate-artifact-manifest.json')
    archive = load_translation_attempt_archive(str(report)+'.attempts.json')
    attempts = {a.artifact_id:a for a in archive.attempts}
    edit, = [e for e in manifest.edits if e.finding_id==req['findingId']]
    need(work/'candidate-staging'/edit.relative_path==target and
         source.parts[-len(Path(edit.relative_path).parts):]==Path(edit.relative_path).parts,'MATERIALIZATION')
    root = source.parents[len(Path(edit.relative_path).parts)-1]
    _check_edit(manifest,attempts,edit,root,work/'candidate-staging',dict(findings=findings))
    profile = validate_receipt(f, artifact, source, report)
    ob = analyze(f, functions)
    need(req['programId']==ob['programId'] and req['fragmentId']==ob['fragmentId'], 'MEMBER')
    need(req['eligibilityStatus'] == 'eligible' and profile.observation_boundary_kind == POLICY
         and profile.observation_boundary_identity == ob['obligationIdentity']
         and req['requiredProperties'] == [p.to_dict() for p in profile.required_properties]
         == ob['requiredProperties'] and req['profileIdentity'] == profile.profile_identity
         and req['proofIdentity'] == artifact.proof_identity
         and req['approvedTargetRelationIdentity'] == artifact.effect_relation_set_identity, 'PROFILE')
    if ob.get('logicalProjection') is not None:
        need([p['propertyId'] for p in req['requiredProperties']] == ['memory.fragment-access']
             and not ob.get('synchronizationObligations'), 'COMPOUND_PROJECTION')
        return 'projection', fn, ob['logicalProjection']
    sequence = bool(f['approvalArtifact'].get('l2LrscProofFacts'))
    probe = spec(f, functions, _sequence=sequence, _local_probe=True)
    need('probeIdentity' in probe and bool(probe.get('sequence')) == sequence, 'STACK_OBJECT_REQUIRED')
    return 'local-lrsc' if sequence else 'local-atomic', fn, probe


def _rela(elf, section):
    import struct
    need(section[1] == 4 and section[9] == 24 and section[5] % 24 == 0,
         'FUNCTION_BYTES:rela')
    return struct.iter_unpack('<QQq', elf.slice(section[4], section[5]))


def _guard_symbol(elf, section, index, dynamic):
    import struct
    if not 0 < section[6] < len(elf.sections):
        return False
    table = elf.sections[section[6]]
    if (table[1] != (11 if dynamic else 2) or not 0 < index < table[5] // 24
            or not 0 < table[6] < len(elf.sections)):
        return False
    names = elf.sections[table[6]]
    name, info, other, idx, value, size = struct.unpack(
        '<IBBHQQ', elf.slice(table[4] + index * 24, 24))
    return (info in (16, 18) and not (other or idx or value or size)
            and elf.slice(names[4], names[5]).startswith(b'__stack_chk_fail\0', name))


def _guard_plt(elf, pc):
    """Resolve a classic x86-64 PLT entry through its dynamic JUMP_SLOT."""
    import struct
    sections = [s for s in elf.sections if s[1] == 1 and s[2] & 6 == 6
                and s[3] <= pc and pc + 6 <= s[3] + s[5]]
    if len(sections) != 1:
        return False
    s = sections[0]
    stub = elf.slice(s[4] + pc - s[3], 6)
    if stub[:2] != b'\xff\x25':
        return False
    slot = pc + 6 + struct.unpack_from('<i', stub, 2)[0]
    matches = [(sec, info, add) for sec in elf.sections if sec[1] == 4 and sec[2] & 2
               for off, info, add in _rela(elf, sec) if off == slot]
    if len(matches) != 1:
        return False
    sec, info, add = matches[0]
    return (info & 0xffffffff == 7 and add == 0
            and _guard_symbol(elf, sec, info >> 32, True))


def _function_matches(original, linked, name, region):
    """Only resolve proven out-of-window stack guard calls. Never mask bytes."""
    import struct
    before, after = original.code(name), linked.code(name)
    from .l3_projection_link import linked_calls, rv_object
    if original.type in (2, 3) and original.machine == 62 and before != after:
        return linked_calls(original, linked, name, region)
    if original.type == 1 and original.machine == 243:
        return rv_object(original, linked, name, region)
    if original.type != 1 or original.machine != 62:
        return before == after
    start, size, index, _ = original.symbol(name)
    base = linked.symbol(name)[0]
    if len(after) != size or not base <= region['start'] < region['end'] <= base + size:
        return False
    expected = bytearray(before)
    patched = set()
    for sec in original.sections:
        if sec[7] != index or sec[1] not in (4, 9):
            continue
        for offset, info, addend in _rela(original, sec):
            pos = offset - start
            if not 0 <= pos < size:
                continue
            if (info & 0xffffffff != 4 or addend != -4 or pos < 1 or pos + 4 > size
                    or before[pos-1:pos+4] != b'\xe8\0\0\0\0' or pos in patched
                    or not _guard_symbol(original, sec, info >> 32, False)):
                return False
            if base + pos - 1 < region['end'] and base + pos + 4 > region['start']:
                return False
            dest = base + pos + 4 + struct.unpack_from('<i', after, pos)[0]
            if not _guard_plt(linked, dest):
                return False
            patched.add(pos)
            struct.pack_into('<i', expected, pos, dest + addend - (base + pos))
    return expected == after


def build(root, side, backend, family, fn, model, code, artifact):
    work = root/side
    rv = side == 'source'
    if family is control:
        plan, region = projection.prepare(root,backend,fn,model,side,code)
        count = len(projection.VALUES)
    else:
        work.mkdir()
        (work/'input.c').write_bytes(code)
        (work/'driver.c').write_text(rmw.harness(model))
        flags = ['-march=rv64gc','-mabi=lp64d','-static','-Wl,--no-relax'] if rv else []
        run([backend[side+'Compiler'],'-std=gnu11','-O2','-no-pie','-DRV2X86_NO_MAIN',
             *flags,'input.c','driver.c','-o','marked'],work,'build')
        listing = run(['riscv64-linux-gnu-objdump' if rv else 'objdump','-w','-d','marked'],
                      work,'listing').stdout
        plan = window(instructions(Elf(work/'marked'),fn['name'],listing),model,side)
        region, count = plan['region'], 2*len(rmw.vectors(model))
    elf, original = Elf(work/'marked'), Elf(artifact.artifact_path)
    name = fn['name']
    need(elf.type == 2 and elf.machine == original.machine == (243 if rv else 62),
         'FUNCTION_ELF:'+side)
    # Capture includes the frame anchor. The subject starts after that prefix.
    subject = dict(start=plan['start'], end=plan['end']) if family is control else region
    if not _function_matches(original, elf, name, subject):
        old, new = original.code(name), elf.code(name)
        diff = [i for i,(a,b) in enumerate(zip(old,new)) if a != b]
        if len(old) != len(new):
            diff.append(min(len(old),len(new)))
        base = elf.symbol(name)[0]
        inside = any(subject['start'] <= base+i < subject['end'] for i in diff)
        need(False, f'FUNCTION_BYTES:{side}:type={original.type}:sizes={len(old)}/{len(new)}'
             f':first={diff[:1]}:subject_change={inside}')
    return plan, region, count


def observe(root, original, side, backend, family, fn, model, code, artifact, receipt=None):
    plan, region, count = build(root,side,backend,family,fn,model,code,artifact)
    binary = original/side/'marked'
    work = original/side/'capture'
    before = digest(binary)
    if receipt is None:
        _, _, receipt = family.capture(backend,side,binary,region,work,count,120)
    else:
        need(Elf(binary).execution_image() == Elf(root/side/'marked').execution_image(), 'IMAGE_CHANGED')
    trace = work/'guest-trace.log'
    cmd = work/'execute.command.json'
    token = receipt['token']
    need(isinstance(token,str) and len(token)==64 and set(token)<=set('0123456789abcdef'),'TOKEN')
    need(before == digest(binary) and str(trace) == receipt['rawTracePath']
         and digest(trace) == receipt['rawTraceDigest'] and digest(cmd) == receipt['commandRecordDigest'],
         'CAPTURE_CHANGED')
    record = json.loads(cmd.read_bytes())
    stdout = record['stdout']
    argv = family.command(backend,side,binary,region,trace,token)
    require_json_match(dict(command=list(map(str,argv)),stdout=stdout,stderr='',returnCode=0,
                            timedOut=False),record,'L3_LOCAL_COMMAND')
    parser = control if family is control else amo
    raw = parser.parse_capture(trace.read_text(),token,'riscv64' if side=='source' else 'x86_64',region,count)
    if family is control:
        import re
        lines = stdout.splitlines()
        need(len(lines)==count and all(re.fullmatch(str(i)+r' [0-9a-f]{16} [0-9a-f]{16}',line)
                                      for i,line in enumerate(lines)), 'OUTPUT')
        result, bases = compare(model,raw,plan,count)
        need(result['independentBaseCompared'] is True, 'BASE')
        facts = dict(bases=bases)
    else:
        need(rmw.audit(model,stdout)==count,'OUTCOMES')
        attempts, shapes = check_trace(family,backend,side,model,plan,raw,count)
        facts = dict(attempts=attempts,shapes=shapes)
        result = dict(completed=count,operation=model['operation'],probeIdentity=model['probeIdentity'])
    return dict(environment=dict(backendIdentity=backend['backendIdentity'],side=side),
                binaryDigest=before,window=plan,receipt=receipt,facts=facts,result=result,stdout=stdout)


def evaluate(inputs, selections, work, context, artifact, req, prior, scope, previous=None):
    source,target = context.source,context.target
    context.validate(source,target)
    need([p.level.value for p in prior]==['L0','L1','L2']
         and all(p.status is ValidationStatus.VERIFIED for p in prior),'PREREQUISITES')
    kind, fn, model = resolve(inputs,artifact,req)
    selected = selections[kind]
    family = FAMILIES[kind]
    backend = family.validate(selected['path'])
    need(digest(selected['path'])==selected['digest'] and backend['backendIdentity']==selected['backendIdentity'],
         'SELECTION_CHANGED')
    bindings = {s:context.request_binding(s) for s in ('source','target')}
    location = Path(work)/identity([context.identity,req['requirementIdentity']]).split(':')[1]
    deployment = dict(inputs=inputs,inputDigests={s:digest(p) for s,p in inputs.items()},
                      work=str(work),model=model,bindings=bindings)
    deployment['deploymentIdentity'] = identity(deployment)
    contract = dict(schemaVersion=SCHEMA,deployment=deployment,requirement=req,kind=kind,
                    selection=selected,limitations=LIMITS)
    contract['contractIdentity'] = identity(contract)
    reports = {}
    with tempfile.TemporaryDirectory() as temp:
        if previous is None:
            location.mkdir(parents=True,exist_ok=False)
        for side,program in [('source',source),('target',target)]:
            receipt = None if previous is None else previous['platformReports'][side]['receipt']
            need(previous is None or isinstance(receipt,dict),'MISSING_RECEIPT')
            reports[side] = observe(location if previous is None else Path(temp),location,side,
                                    backend,family,fn,model,Path(inputs[side]).read_bytes(),program,receipt)
    context.validate(source,target)
    need(all(digest(p)==deployment['inputDigests'][s] for s,p in inputs.items()),'INPUT_CHANGED')
    need(reports['source']['receipt']['token'] != reports['target']['receipt']['token'],'REUSED_TOKEN')
    if kind in ('local-atomic','local-lrsc'):
        from .l3_local_sync_evidence import compare as compare_sync
        comparisons,reasons = compare_sync(model,reports,req,prior,scope,previous)
    else:
        matched = all(reports['source'][k]==reports['target'][k] for k in ('result','stdout'))
        reasons = [] if matched else ['L3_LOCAL_DIFFERENTIAL_MISMATCH']
        comparisons = {p['propertyId']:dict(status='verified' if matched else 'failed',reasonCodes=reasons,model=identity(model),
                                            observations=identity(reports)) for p in req['requiredProperties']}
    fragment = close_dimensions(contract,reports,bindings,artifact,source,target,prior,scope,comparisons,LIMITS)
    detail = dict(schemaVersion=SCHEMA,contract=contract,executionBindings=bindings,platformReports=reports,
                fragmentResult=fragment,physicalMicroarchitectureClaimed=False,reasonCodes=reasons,
                providerInvoked=True,providerId=kind,providerKind='explicit',contractSchemaVersion=SCHEMA,
                executionIdentity=next(iter(fragment['dimensionResults'].values()))['executionIdentity'])

    if kind in ('local-atomic','local-lrsc'):
        detail['comparison'] = comparisons
    return detail


def requirement(manifest, artifact):
    req, = [r for r in parse_l3_requirement_manifest(manifest).requirements
            if r['fragmentId']==artifact.fragment_id]
    return req


def execute(c, selections, **kwargs):
    need(c.get('localObservation') is True and not kwargs.get('l3_intent_issue'),'CONFIGURATION')
    need(kwargs['validation_plan'].profile is ValidationProfile.MICROARCH,'PLAN')
    artifact = kwargs['translation_artifact']
    req = requirement(kwargs['l3_requirement_manifest'],artifact)
    prior = kwargs['prior_layer_results']
    inputs = {s:str(Path(c[s+'Path']).resolve()) for s in ('source','target','report')}
    inputs['clang'] = c['clang']
    scope = route_scope(prior,artifact,req,kwargs.get('l3_attempt_binding'),json.loads(Path(inputs['report']).read_bytes()))
    detail = evaluate(inputs,selections,str(Path(c['workDirectory']).resolve()),
                      kwargs['l3_execution_context'],artifact,req,prior,scope)
    return ValidationLayerResult(ValidationLevel.L3,ValidationStatus(detail['fragmentResult']['status']),identity(detail),json.dumps(detail,sort_keys=True))


def audit(result, attempt, layer, detail, config):
    from .l3_mechanism_selection import load
    need(digest(config['selectionPath'])==config['selectionDigest'],'SELECTION_CHANGED')
    selections = load(config['selectionPath'])
    need(detail['schemaVersion']==SCHEMA and detail['contract']['kind'] in selections,'ROUTE')
    need([p['level'] for p in attempt['validation']['layers']]==['L0','L1','L2','L3'],'LAYERS')
    artifact = translation_artifact_from_dict(attempt['translationArtifact'])
    req = requirement(result['translationEvaluationLink']['l3Requirements'],artifact)
    contract = detail['contract']
    need(contract['deployment']['inputs']['clang']==config['routeConfig']['clang'],'CLANG')
    prior,scope = replay_scope(result,attempt,artifact,req,contract)
    context = L3ExecutionContext(program_artifact_from_dict(result['sourceProgramArtifact']),
                                 program_artifact_from_dict(result['targetProgramArtifact']),
                                 detail['executionBindings']['source']['invocationId'])
    dep = contract['deployment']
    expected = evaluate(dep['inputs'],selections,dep['work'],
                        context,artifact,req,prior,scope,detail)
    require_json_match(expected,detail,'L3_LOCAL_REPLAY')
    need(layer['status']==expected['fragmentResult']['status'] and layer['evidenceIdentity']==identity(expected),'RESULT_CHANGED')


def audit_evaluation(result):
    """Independently bind the saved batch request, including all negative members."""
    from .evaluation import _request_identity, evaluation_request_from_dict
    from .l3_intent_requirements import classify_l3_requirements
    from .l3_intent_ingress import validate_receipt
    source = program_artifact_from_dict(result['sourceProgramArtifact'])
    target = program_artifact_from_dict(result['targetProgramArtifact'])
    work = Path(source.artifact_path).resolve().parents[1]
    request = evaluation_request_from_dict(json.loads((work.parent/'evaluation-request.json').read_bytes()))
    from .l2_compiler_interface import resolve_automatic
    request = resolve_automatic(request,work/request.translated_report)
    need(_request_identity(request)==result['requestIdentity'] and result['status']=='verified'
         and work/request.source_build.output_relative_path==Path(source.artifact_path)
         and work/request.target_build.output_relative_path==Path(target.artifact_path),'REQUEST')
    descriptor = request.runtime_registry_template['validators']['L3']
    config = descriptor['config']
    need(descriptor['type']=='l3-mechanism-route' and
         config['routeConfig']['localObservation'] is True,'ROUTE')
    report = (work/request.translated_report).resolve()
    inputs = dict(report=str(report),source=str((Path(request.source_root)/request.source_relative_path).resolve()),
                  target=str((work/'candidate-staging'/request.target_relative_path).resolve()),
                  clang=config['routeConfig']['clang'])
    data = json.loads(report.read_bytes())
    manifest = classify_l3_requirements(data)
    require_json_match(manifest.to_dict(),result['translationEvaluationLink']['l3Requirements'],'L3_LOCAL_MANIFEST')
    members = result['attempts']
    need(len(members)==len(manifest.requirements)==len(data['findings']) and
         len({a['fragmentId'] for a in members})==len(members),'COVERAGE')
    fragments = []
    executions = set()
    for req in manifest.requirements:
        attempt, = [a for a in members if a['fragmentId']==req['fragmentId']]
        layers = attempt['validation']['layers']
        need(attempt['findingId']==req['findingId'] and attempt['status']=='verified'
             and all(p['status']=='verified' for p in layers),'MEMBER_STATUS')
        if req['eligibilityStatus']=='not_applicable':
            f, = [f for f in data['findings'] if f['fragment']['id']==req['fragmentId']]
            profile = validate_receipt(f,translation_artifact_from_dict(attempt['translationArtifact']),
                                       inputs['source'],report)
            need(profile.intent_kind.value=='none' and not req['requiredProperties']
                 and [p['level'] for p in layers]==['L0','L1','L2']
                 and attempt['profileSelectionReason']=='l3.discovery.not_applicable','NEGATIVE_MEMBER')
            continue
        need(req['eligibilityStatus']=='eligible' and len(layers)==4,'MISSING_MEMBER')
        detail = json.loads(layers[3]['detail'])
        dep = detail['contract']['deployment']
        need(dep['inputs']==inputs and Path(dep['work'])==work/'l3-memory-trace'/attempt['attemptArtifactId'],
             'DEPLOYMENT')
        audit(result,attempt,layers[3],detail,config)
        fragments.append(detail['fragmentResult'])
        executions.add(detail['executionIdentity'])
    need(fragments and len(executions)==len(fragments),'EXECUTIONS')
    return dict(status='verified',requirementManifestIdentity=manifest.manifest_identity,
                fragments=fragments,programExecutionUnitCount=len(executions),
                physicalMicroarchitectureEquivalenceClaimed=False)
