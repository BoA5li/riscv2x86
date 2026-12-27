"""Deploy the real approved fence translation with byte-identical region labels."""
from .project_validation_operation import report_operation, flags as operation_flags

import json
from pathlib import Path
import tempfile
import re
from .l3_trace_support import Elf,digest,identity,run,save
from .l3_fence_spec import spec,samples,harness
from .l3_fence_machine import region_mechanism
from .l3_control_deployment import label_assembly,region_of,flags

SCHEMA='riscv2x86.fence-execution-deployment.v1'


from .l3_trace_support import require_json_document,require_json_match

@report_operation
def bound_inputs(source,target,report,finding,clang):
    from .mechanism_route_checks import compiler_bound_finding
    from .approved_replacement import approved_replacement
    from .automatic_batch_cli import inspect_entry_points
    bound,snapshot=compiler_bound_finding(source,report,finding['fragment']['id'])
    if bound != finding:
        raise ValueError('L3_FENCE_COMPILER_FINDING_MISMATCH')
    fence = spec(finding, snapshot['functions'])
    function, = [row for row in snapshot['functions'] if row['functionId'] == fence['functionId']]
    _,fresh=inspect_entry_points(Path(source),clang=clang)
    used=('functionId','sourceDigest','parameterTypes','returnType','l2OperandBoundary','compilerAtomicFunctionScope')
    matching = [row for row in fresh if row['functionId'] == function['functionId']]
    if len(matching) != 1 or any(matching[0].get(key) != function.get(key) for key in used):
        raise ValueError('L3_FENCE_COMPILER_REBUILD_MISMATCH')
    data = Path(source).read_bytes()
    actual = Path(target).read_bytes()
    a, b = finding['rewriteBeginOffset'], finding['rewriteEndOffset']
    if data[a:b].decode() != finding['rawSourceText']:
        raise ValueError('L3_FENCE_SOURCE_MATERIALIZATION_MISMATCH')
    if data[:a] + approved_replacement(finding).encode() + data[b:] != actual:
        from .candidate_materialization import load_candidate_artifact_manifest
        from .native_instance_erasure import materialized_ranges
        from .translation_attempt import load_translation_attempt_archive
        staging = next((parent for parent in Path(target).parents if parent.name == 'candidate-staging'), None)
        if staging is None:
            raise ValueError('L3_FENCE_TARGET_MATERIALIZATION_MISMATCH')
        manifest = load_candidate_artifact_manifest(staging.parent / 'candidate-artifact-manifest.json')
        archive = load_translation_attempt_archive(str(report) + '.attempts.json')
        if manifest.translated_report_digest != digest(report) or manifest.attempt_archive_id != archive.archive_id:
            raise ValueError('L3_FENCE_TARGET_MANIFEST_MISMATCH')
        rel = Path(target).relative_to(staging).as_posix()
        ranges = materialized_ranges(data, actual, [e.to_dict() for e in manifest.edits if e.relative_path == rel],
                                     {attempt.artifact_id: attempt for attempt in archive.attempts})
        if sum(span['source'] == [a, b] for span in ranges.values()) != 1:
            raise ValueError('L3_FENCE_TARGET_MATERIALIZATION_MISMATCH')
    return fence,samples(fence),function


def label_function(text, name):
    lines = text.splitlines(keepends=True)
    entry = [i for i, line in enumerate(lines) if line.strip() == name + ':']
    end = [i for i, line in enumerate(lines)
           if re.match(r'^\s*\.size\s+' + re.escape(name) + r'\s*,', line)]
    if len(entry) != 1 or len(end) != 1 or entry[0] >= end[0]:
        raise ValueError('L3_FENCE_ASSEMBLY_FUNCTION_BOUNDARY_UNAVAILABLE')
    start, stop = entry[0], end[0]
    return ''.join(lines[:start]) + label_assembly(''.join(lines[start:stop]), False) + ''.join(lines[stop:])


def build_side(path,side,plan,function,backend,artifact,work):
    work.mkdir(parents=True);c=work/'input.c';c.write_bytes(Path(path).read_bytes())
    asm=work/'compiler.s';marked=work/'region.s';obj=work/'region.o';wrapper=work/'harness.c';binary=work/'program';cc=backend[side+'Compiler']
    from .project_validation_operation import require_compiler
    require_compiler(side,cc)
    from .l3_trace_deployment import subject_flags
    original=Elf(artifact.artifact_path)
    run([cc,*flags(side),*subject_flags(original,function['name']),'-S',c,'-o',asm],work,'compile')
    # These metadata labels add no instructions; original APP bytes alone are observed.
    marked.write_text(label_function(asm.read_text(),function['name']))
    run([cc,*flags(side),'-c',marked,'-o',obj],work,'assemble')
    if digest(artifact.artifact_path)!=artifact.artifact_digest or original.machine!=(243 if side=='source' else 62) or Elf(obj).code(function['name'])!=original.code(function['name']):
        raise ValueError('L3_FENCE_SEMANTIC_FUNCTION_BYTES_CHANGED:'+side)
    wrapper.write_text(harness(function['name'],None,plan))
    linker=['-Wl,--build-id=none']+(['-Wl,--no-relax'] if side=='source' else [])
    run([cc,*operation_flags(side,flags(side),driver=True),'-no-pie',wrapper,obj,*linker,'-o',binary],work,'link')
    final=Elf(binary)
    if final.type!=2 or final.machine!=original.machine or final.code(function['name'])!=original.code(function['name']):
        raise ValueError('L3_FENCE_LINKED_FUNCTION_BYTES_CHANGED:'+side)
    region=region_of(final,function['name'],False)
    return {'semanticArtifact':{'artifactId':artifact.artifact_id,'artifactPath':str(Path(artifact.artifact_path).resolve()),'artifactDigest':artifact.artifact_digest,'buildIdentity':artifact.build_identity},
            'executionArtifact':{'artifactPath':str(binary),'artifactDigest':digest(binary)},
            'region':region,'machineMechanism':region_mechanism(final,region),
            'files':{str(p):digest(p) for p in (c,asm,marked,obj,wrapper,binary,Path(artifact.artifact_path),*work.glob('*.command.json'))}}


@report_operation
def prepare(source,target,report,finding,backend,source_artifact,target_artifact,directory,clang):
    source,target,report=map(lambda p:Path(p).resolve(),(source,target,report));work=Path(directory).resolve();work.mkdir(parents=True,exist_ok=False)
    fence,plan,function=bound_inputs(source,target,report,finding,clang)
    body={'schemaVersion':SCHEMA,'backendIdentity':backend['backendIdentity'],'spec':fence,'samplePlan':plan,
          'functionName':function['name'],'inputs':{'source':str(source),'target':str(target),'report':str(report)},
          'inputDigests':{str(p):digest(p) for p in (source,target,report)},'clang':clang,'clangDigest':digest(clang),
          'sides':{side:build_side(p,side,plan,function,backend,a,work/side) for side,p,a in
                   (('source',source,source_artifact),('target',target,target_artifact))},
          'outsideFragmentEffectsClaimed':False,'physicalMicroarchitectureClaimed':False}
    require_json_document(body,'L3_FENCE_DEPLOYMENT_JSON_INVALID')
    value=dict(body,deploymentIdentity=identity(body));save(work/'deployment.json',value);return value


@report_operation
def validate(value,backend,source_artifact,target_artifact):
    require_json_document(value,'L3_FENCE_DEPLOYMENT_JSON_INVALID')
    if (value.get('schemaVersion')!=SCHEMA or value.get('deploymentIdentity')!=identity({k:v for k,v in value.items() if k!='deploymentIdentity'})
            or value['backendIdentity']!=backend['backendIdentity'] or value['physicalMicroarchitectureClaimed'] is not False
            or value['outsideFragmentEffectsClaimed'] is not False):raise ValueError('L3_FENCE_DEPLOYMENT_INVALID')
    for p,sha in value['inputDigests'].items():
        if digest(p)!=sha:raise ValueError('L3_FENCE_INPUT_CHANGED')
    if digest(value['clang'])!=value['clangDigest']:raise ValueError('L3_FENCE_COMPILER_CHANGED')
    paths=value['inputs'];data=json.loads(Path(paths['report']).read_text())
    findings = [row for row in data['findings'] if row['fragment']['id'] == value['spec']['fragmentId']]
    if len(findings) != 1:
        raise ValueError('L3_FENCE_FRAGMENT_BINDING_REQUIRED')
    fence,plan,function=bound_inputs(paths['source'],paths['target'],paths['report'],findings[0],value['clang'])
    require_json_match({'spec':fence,'samplePlan':plan,'functionName':function['name']},
        {key:value[key] for key in ('spec','samplePlan','functionName')},'L3_FENCE_SPEC_REPLAY_MISMATCH')
    for side,artifact in (('source',source_artifact),('target',target_artifact)):
        item=value['sides'][side]
        expected={'artifactId':artifact.artifact_id,'artifactPath':str(Path(artifact.artifact_path).resolve()),'artifactDigest':artifact.artifact_digest,'buildIdentity':artifact.build_identity}
        if item['semanticArtifact']!=expected:raise ValueError('L3_FENCE_SEMANTIC_ARTIFACT_MISMATCH')
        for p,sha in item['files'].items():
            if digest(p)!=sha:raise ValueError('L3_FENCE_DEPLOYMENT_FILE_CHANGED')
        with tempfile.TemporaryDirectory(prefix='rv2x86-fence-replay-') as temp:
            fresh=build_side(paths[side],side,plan,function,backend,artifact,Path(temp)/side)
            actual=Elf(item['executionArtifact']['artifactPath']);rebuilt=Elf(fresh['executionArtifact']['artifactPath'])
            require_json_match({'image':rebuilt.execution_image(),'region':fresh['region'],'machine':fresh['machineMechanism']},
                {'image':actual.execution_image(),'region':item['region'],'machine':item['machineMechanism']},'L3_FENCE_INDEPENDENT_REBUILD_MISMATCH')
            if (actual.execution_image()!=rebuilt.execution_image() or item['region']!=fresh['region']
                    or item['machineMechanism']!=fresh['machineMechanism']
                    or digest(item['executionArtifact']['artifactPath'])!=item['executionArtifact']['artifactDigest']
                    or actual.code(function['name'])!=Elf(artifact.artifact_path).code(function['name'])):
                raise ValueError('L3_FENCE_INDEPENDENT_REBUILD_MISMATCH')
    return value
