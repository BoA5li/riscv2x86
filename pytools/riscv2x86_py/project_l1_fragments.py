"""Finite project execution with paired, compiler-bound statement probes."""
from hashlib import sha256
import json
from pathlib import Path
import re
from types import SimpleNamespace
from typing import NamedTuple

from . import native_captured_deployment as d
from . import native_project_evaluation as project
from .native_external_providers import checked
from .project_acquisition import StageFailure
from .native_instance_erasure import materialized_ranges

SCHEMA = 'riscv2x86.project-l1-fragment-observation.v1'
SIDES = ('source', 'target')
EXCLUDED = 'excluded-under-compiler-query-contracts'


class Context(NamedTuple):
    spec_path: str
    spec: dict
    baseline: Path
    bindings: list
    selected: list
    raw: dict


def plan(report, app, specs, raw, edits, archive):
    """Bind every successful finding to its exact checked materialized ranges."""
    from .physical_edit_binding import _check_binding
    instances = {item['instanceBindingIdentity']: item for item in app['facts']['instances']}
    attempts = {a.artifact_id: a for a in archive.attempts}
    if any(edit['relativePath'] != 'input.i' for edit in edits):
        raise ValueError('FRAGMENT_L1_PROJECT_TRANSLATION_UNIT_UNSUPPORTED')
    ranges = materialized_ranges(raw['source'], raw['target'], edits, attempts)
    selected = []
    bindings = []
    for edit in edits:
        attempt = attempts[edit['attemptArtifactId']]
        index = int(attempt.finding_id.split(':', 2)[1])
        finding = report['findings'][index]
        fragment = finding['fragment']
        physical = finding['physicalEditBinding']
        _check_binding(physical)
        instance = physical['instanceBindingIdentity']
        if (physical['findingIndex'] != index or attempt.fragment_id != fragment['id']
                or physical['source']['digest'] != specs['source']['input']['digest']
                or physical['physicalRange'] != [edit['beginOffset'], edit['endOffset']]
                or physical['statementDigest'] != edit['sourceSliceDigest']):
            raise ValueError('FRAGMENT_L1_COMPILER_BINDING_MISMATCH')
        if instance not in instances:
            raise ValueError('FRAGMENT_L1_APPLICABILITY_INSTANCE_MISSING')
        row = {'fragmentId': fragment['id'], 'findingId': attempt.finding_id,
               'instanceBindingIdentity': instance, 'attemptArtifactId': attempt.artifact_id}
        if instances[instance]['sourceGuardClassification'] == EXCLUDED:
            bindings.append({**row, 'disposition': 'source-excluded', 'status': 'not-covered'})
            continue
        if (instances[instance]['unstructuredControlFlow'] or
                any(fragment.get(key) for key in ('gotoLabels', 'hasAsmGoto',
                    'hasExternalControlFlow', 'hasNonLocalControl', 'hasNonLocalControlDependency'))):
            bindings.append({**row, 'disposition': 'unsupported-statement-boundary', 'status': 'inconclusive'})
            continue
        spans = ranges[attempt.finding_id]
        if any(not raw[side][slice(*spans[side])].rstrip().endswith(b';') for side in SIDES):
            # The compiler-approved replacement can also be one compound statement.
            if (not raw['source'][slice(*spans['source'])].rstrip().endswith(b';')
                    or not raw['target'][slice(*spans['target'])].rstrip().endswith(b'}')):
                bindings.append({**row, 'disposition': 'unsupported-statement-boundary', 'status': 'inconclusive'})
                continue
        selected.append({**row, 'ranges': spans})
        bindings.append({**row, 'disposition': 'selected'})
    if len({row['instanceBindingIdentity'] for row in bindings}) != len(bindings):
        raise ValueError('FRAGMENT_L1_DUPLICATE_INSTANCE')
    return bindings, selected


def instrument(raw, selected, side, token):
    """Create a variant whose finalizer writes probe records on a separate stream."""
    name = 'rv2x86_l1_' + token
    if re.search(rb'\b' + name.encode() + rb'\w*\b', raw):
        raise ValueError('FRAGMENT_L1_PROBE_IDENTIFIER_COLLISION')
    relaxed_memory_order = 0  # GNU atomic built-ins use the value of __ATOMIC_RELAXED.
    prefix = f'''
extern long {name}_write(int, const void *, unsigned long) __asm__("write");
static unsigned int {name}_hits[{len(selected)}][2];
static void {name}_mark(unsigned int site, unsigned int edge) {{
    __asm__ volatile("" ::: "memory");
    __atomic_store_n(&{name}_hits[site][edge], 1U, {relaxed_memory_order});
    __asm__ volatile("" ::: "memory");
}}
static void __attribute__((destructor)) {name}_report(void) {{
'''
    for index in range(len(selected)):
        label = f'RV2X86-L1:{token}:{index}:00\\n'
        prefix += f'''
    char row_{index}[] = "{label}";
    row_{index}[sizeof(row_{index}) - 4] += __atomic_load_n(&{name}_hits[{index}][0], {relaxed_memory_order});
    row_{index}[sizeof(row_{index}) - 3] += __atomic_load_n(&{name}_hits[{index}][1], {relaxed_memory_order});
    (void){name}_write(2, row_{index}, sizeof(row_{index}) - 1);
'''
    prefix += '}\n'
    for index, item in sorted(enumerate(selected), key=lambda entry: entry[1]['ranges'][side], reverse=True):
        begin, end = item['ranges'][side]
        raw = (raw[:begin] + f'do {{ {name}_mark({index}, 0); '.encode()
               + raw[begin:end] + f' {name}_mark({index}, 1); }} while (0);'.encode() + raw[end:])
    return prefix.encode() + raw


def decode(stderr, token, count):
    prefix = f'RV2X86-L1:{token}:'.encode()
    pattern = re.compile(re.escape(prefix) + rb'([0-9]{1,10}):([01])([01])\n')
    rows = {}
    for match in pattern.finditer(stderr):
        index = int(match[1])
        if index in rows or index >= count or match[2] < match[3]:
            raise ValueError('FRAGMENT_L1_PROBE_RECORD_INVALID')
        rows[index] = [match[2] == b'1', match[3] == b'1']
    remaining = pattern.sub(b'', stderr)
    if prefix in remaining or len(rows) != count:
        raise ValueError('FRAGMENT_L1_PROBE_RECORD_INCOMPLETE')
    return remaining, rows


def compare_case(base, probe, expected_exit_codes):
    """Qualify an observation only when the instrumented runs match their baselines."""
    if base['source']['exit'] not in expected_exit_codes:
        return 'inconclusive'
    for side in SIDES:
        original, observed = base[side], probe[side]
        if (original['failure'] or observed['failure']
                or any(original[key] != observed[key] for key in ('exit', 'stdout', 'stderr'))):
            return 'inconclusive'
    if all(base['source'][key] == base['target'][key] for key in ('exit', 'stdout', 'stderr')):
        return 'verified'
    return 'failed'


def _context(evaluation_path, api_result=None):
    from . import native_original_evaluation as original
    from .evaluation import load_evaluation_request
    from .program_l1_execution import check as check_execution
    from .native_original_applicability import check as check_app
    from .candidate_materialization import load_candidate_artifact_manifest
    from .translation_attempt import load_translation_attempt_archive

    evaluation = original.check(evaluation_path)
    result = d.read(evaluation['evaluationResult']['path'])
    request = load_evaluation_request(evaluation['boundRequest']['path'])
    config = request.runtime_registry_template['validators']['L1']['config']
    spec_path = config['specPath']
    spec = project.check(spec_path)
    app = check_app(config['applicabilityPath'])
    if app['project'] != d.snapshot(spec_path):
        raise ValueError('FRAGMENT_L1_APPLICABILITY_PROJECT_MISMATCH')
    original_root = Path(evaluation_path).resolve().parent / 'evaluation'
    evidence = next((layer for attempt in result['attempts']
                     for layer in (attempt.get('validation') or {}).get('layers', [])
                     if layer['level'] == 'L1'), None)
    if evidence is None:
        raise ValueError('FRAGMENT_L1_BASELINE_EXECUTION_REQUIRED')
    detail = json.loads(evidence['detail'])
    ref = detail['projectEvidence']['l1Execution']
    execution = check_execution(ref['path'])
    builds = {side: d.read(execution['builds'][side]['path']) for side in SIDES}
    baseline = Path(ref['path']).parent
    raw = {side: Path(builds[side]['input']['path']).read_bytes() for side in SIDES}
    manifest = load_candidate_artifact_manifest(original_root / 'candidate-artifact-manifest.json')
    archive = load_translation_attempt_archive(request.attempt_archive)
    bindings, selected = plan(d.read(request.translated_report), app, builds, raw,
                              [edit.to_dict() for edit in manifest.edits], archive)
    if api_result is not None:
        from . import native_original_api as api
        baseline = Path(api_result).resolve().parent
        assessment = api.check(api_result)
        inputs = d.read(baseline / 'inputs.json')
        if (inputs['spec'] != d.snapshot(spec_path) or assessment['caseCount'] != 1
                or not assessment['bodyLinkAttributionComplete']
                or not assessment['protocolComplete']['source']
                or assessment['returnCodes']['source'] != 0 or any(assessment['executionFailures'].values())):
            raise ValueError('FRAGMENT_L1_SINGLE_TYPED_API_CASE_REQUIRED')
        identities = set(assessment['function']['instanceBindingIdentities'])
        bindings = [row for row in bindings if row['instanceBindingIdentity'] in identities]
        selected = [row for row in selected if row['instanceBindingIdentity'] in identities]
        if not bindings or len(bindings) != len(identities):
            raise ValueError('FRAGMENT_L1_API_INSTANCE_BINDING_REQUIRED')
    return Context(spec_path, spec, baseline, bindings, selected, raw)


def _run_pair(spec_path, spec, root, selected, raw, token, api_result=None):
    programs, builds = {}, {}
    for side in SIDES:
        folder = root / side
        folder.mkdir()
        body = folder / 'input.i'
        body.write_bytes(instrument(raw[side], selected, side, token))
        binary = folder / 'program'
        builds[side] = project.build_side(spec_path, side, body, binary, probe_input=d.digest(body))
        programs[side] = SimpleNamespace(artifact_path=str(binary))
    if api_result is None:
        project.observe(spec, programs['source'], programs['target'], root / 'execution')
    else:
        _api_runs(spec_path, spec, builds, Path(api_result).resolve().parent,
                  root / 'execution', readback=False)


def _api_runs(spec_path, spec, builds, baseline, root, *, readback):
    from . import native_original_api as api
    inputs = d.read(baseline / 'inputs.json')
    _, request, selected, driver, _ = api.request_context(spec_path, inputs['request']['path'])
    texts = {'driver.c': driver.encode()}
    for side in SIDES:
        texts[side + '-witness.i'] = Path(builds[side]['input']['path']).read_bytes() + api.witness(selected)
    if not readback:
        root.mkdir()
        for name, contents in texts.items():
            (root / name).write_bytes(contents)
    if any((root / name).read_bytes() != contents for name, contents in texts.items()):
        raise ValueError('FRAGMENT_L1_API_DRIVER_CHANGED')
    for name, argv, cwd, env in api.recipe(spec, builds, selected, root):
        if not readback:
            project.command(argv, cwd, env, root / name, spec['timeoutSeconds'])
        record = project.validate_execution_record(d.read(root / name / 'execution.json'))
        if (record['arguments'] != argv or record['directory'] != cwd or record['environment'] != env
                or (not name.startswith('run-') and (record['returnCode'] or record['failureReason']))):
            raise ValueError('FRAGMENT_L1_API_RECIPE_FAILED:' + name)
    for side in SIDES:
        obj = builds[side]['object']['path']
        facts = d.attribution(obj, root / (side + '-program'), root / (side + '-link.map'))
        matching = [row for row in facts['definitions'] if row['symbol']['name'] == selected['name']]
        line = obj + ': definition of ' + selected['name']
        trace = (root / ('link-' + side) / 'stderr.log').read_text().splitlines()
        if len(matching) != 1 or not matching[0]['verified'] or sum(
                entry == line or entry.endswith(': ' + line) for entry in trace) != 1:
            raise ValueError('FRAGMENT_L1_API_VARIANT_BODY_UNPROVED:' + side)
    return api, request, selected


def _streams(folder):
    row = project.validate_execution_record(d.read(folder / 'execution.json'))
    result = {'exit': row['returnCode'], 'failure': row['failureReason']}
    for channel in ('stdout', 'stderr'):
        path = folder / (channel + '.log')
        if path.stat().st_size > 16 * 1024 * 1024:
            raise ValueError('FRAGMENT_L1_LOG_BUDGET_EXCEEDED')
        result[channel] = path.read_bytes()
    return result


def _facts(spec_path, spec, baseline, root, bindings, selected, raw, token, api_result=None):
    if not selected:
        return bindings
    programs, builds = {}, {}
    for side in SIDES:
        folder = root / side
        body, binary = folder / 'input.i', folder / 'program'
        if body.read_bytes() != instrument(raw[side], selected, side, token):
            raise ValueError('FRAGMENT_L1_VARIANT_CHANGED')
        programs[side] = SimpleNamespace(artifact_path=str(binary), artifact_digest=d.digest(binary))
        builds[side] = project.build_record(programs[side], spec, side, probe_input=d.digest(body))
    acquired = root / 'execution'
    cases = spec['cases']
    if api_result is not None:
        api, request, entry = _api_runs(spec_path, spec, builds, baseline, acquired, readback=True)
        cases = [{'caseId': 'declared-typed-api-case', 'expectedExitCodes': [0]}]
    else:
        observations = project.rederive_observations(spec, programs['source'], programs['target'], acquired)
        if observations['loaderListFailed']:
            raise ValueError('FRAGMENT_L1_VARIANT_LOADER_UNAVAILABLE')
        for side in SIDES:
            library = builds[side]['library']
            listing = (acquired / ('loader-list-' + side) / 'stdout.log').read_text(errors='strict')
            paths = [line.split('=>', 1)[1].split(' (', 1)[0].strip()
                     for line in listing.splitlines() if '=>' in line]
            if not any(path.startswith('/') and Path(path).resolve() == Path(library['path']).resolve()
                       for path in paths):
                raise ValueError('FRAGMENT_L1_VARIANT_LIBRARY_NOT_SELECTED:' + side)
    by_id = {row['instanceBindingIdentity']: [] for row in selected}
    for index, case in enumerate(cases):
        paths = {side: Path('run-' + side) if api_result is not None
                 else Path(f'case-{index:06d}') / side for side in SIDES}
        base = {side: _streams(baseline / paths[side]) for side in SIDES}
        probe = {side: _streams(acquired / paths[side]) for side in SIDES}
        hits = {}
        for side in SIDES:
            try:
                probe[side]['stderr'], hits[side] = decode(probe[side]['stderr'], token, len(selected))
            except ValueError:
                hits[side] = {}
        functional = compare_case(base, probe, case['expectedExitCodes'])
        if api_result is not None and functional == 'verified':
            pair = {'run-' + side: {'returnCode': probe[side]['exit'],
                    'failureReason': probe[side]['failure']} for side in SIDES}
            streams = {side: (probe[side]['stdout'], probe[side]['stderr']) for side in SIDES}
            if api.compare_outputs(pair, streams, entry, request['domain'])['processObservationStatus'] != 'observed-agreement':
                functional = 'inconclusive'
        for number, row in enumerate(selected):
            coverage = {side: hits[side].get(number) for side in SIDES}
            if all(events == [True, True] for events in coverage.values()):
                status = functional
            elif all(events in ([True, True], [False, False]) for events in coverage.values()):
                status = 'not-covered' if functional == 'verified' else 'inconclusive'
            else:
                status = 'inconclusive'
            by_id[row['instanceBindingIdentity']].append({
                'caseIndex': index, 'caseId': case['caseId'], 'status': status,
                'probeEvents': coverage, 'functionalComparison': functional})
    for row in bindings:
        if row['disposition'] != 'selected':
            continue
        cases = by_id[row['instanceBindingIdentity']]
        statuses = {case['status'] for case in cases}
        row['cases'] = cases
        row['comparedHitCaseIndices'] = [case['caseIndex'] for case in cases
                                         if case['status'] in ('verified', 'failed')]
        row['status'] = next(status for status in ('failed', 'verified', 'inconclusive', 'not-covered')
                             if status in statuses)
    return bindings


def _result(evaluation_path, root, token, context, *, capture_error=None, api_result=None):
    from .native_original_evaluation import inventory
    spec_path, spec, baseline, bindings, selected, raw = context
    if capture_error is None:
        facts = _facts(spec_path, spec, baseline, root, bindings, selected, raw, token, api_result)
    else:
        facts = [{**row, 'status': 'inconclusive'} if row['disposition'] == 'selected' else row
                 for row in bindings]
    return d.seal({
        'schemaVersion': SCHEMA, 'evaluation': d.snapshot(evaluation_path),
        'project': d.snapshot(spec_path), 'token': token, 'instances': facts,
        'apiResult': d.snapshot(api_result) if api_result is not None else None,
        'captureError': capture_error, 'files': [x for x in inventory(root)
                                                if x['path'] != str(root / 'result.json')],
        'scope': ('paired-instrumented-api-statements-and-typed-output' if api_result is not None
                  else 'paired-instrumented-project-statements-and-finite-process-output'),
        'canonicalInstructionCoverageVerified': False,
    }, 'resultIdentity')


def acquire(evaluation_path, output, *, api_result=None):
    inputs = [d.snapshot(evaluation_path)]
    if api_result is not None:
        inputs.append(d.snapshot(api_result))
    context = _context(evaluation_path, api_result)
    spec_path, spec, _, _, selected, raw = context
    root = Path(output).resolve()
    if root.is_relative_to(Path(evaluation_path).resolve().parent):
        raise ValueError('FRAGMENT_L1_OUTPUT_MUST_BE_OUTSIDE_BASELINE')
    root.mkdir(parents=True, exist_ok=False)
    token = sha256(inputs[0]['digest'].encode()).hexdigest()[:24]
    try:
        if selected:
            _run_pair(spec_path, spec, root, selected, raw, token, api_result)
        value = _result(evaluation_path, root, token, context, api_result=api_result)
    except (StageFailure, OSError, ValueError) as exc:
        value = _result(evaluation_path, root, token, context, capture_error=str(exc), api_result=api_result)
    for item in inputs:
        d.verify_snapshot(item)
    project.write(root / 'result.json', value)
    return value


def check(path):
    path = Path(path).resolve(strict=True)
    value = d.read(path)
    checked(value, 'resultIdentity')
    if value['schemaVersion'] != SCHEMA or path.name != 'result.json':
        raise ValueError('FRAGMENT_L1_RESULT_INVALID')
    evaluation = value['evaluation']['path']
    d.verify_snapshot(value['evaluation'])
    token = sha256(value['evaluation']['digest'].encode()).hexdigest()[:24]
    if value['apiResult'] is not None:
        d.verify_snapshot(value['apiResult'])
    api_result = value['apiResult']['path'] if value['apiResult'] is not None else None
    context = _context(evaluation, api_result)
    try:
        expected = _result(evaluation, path.parent, token, context, api_result=api_result)
    except (StageFailure, OSError, ValueError):
        if not isinstance(value['captureError'], str) or not value['captureError']:
            raise
        expected = _result(evaluation, path.parent, token, context, capture_error=value['captureError'], api_result=api_result)
    if expected != value:
        raise ValueError('FRAGMENT_L1_RESULT_REDERIVATION_MISMATCH')
    return expected


def acquire_corpus(progress_path, output):
    """Run one probe build pair per checked, evaluated build context."""
    from .native_project_corpus import check as check_corpus
    progress = d.snapshot(progress_path)
    contexts = check_corpus(progress['path'])['contexts']
    d.verify_snapshot(progress)
    root = Path(output).resolve()
    root.mkdir(parents=True, exist_ok=False)
    records = []
    for index, item in enumerate(contexts):
        formal = item.get('formal') or {}
        evaluation = formal.get('resultPaths', {}).get('evaluation')
        row = {'contextId': item['contextId'], 'result': None, 'reason': None}
        if evaluation is None:
            row['reason'] = 'formal-evaluation-unavailable'
        else:
            try:
                run = root / f'{index:06d}'
                value = acquire(evaluation, run)
                row['result'] = d.snapshot(run / 'result.json')
                row['instanceStatuses'] = [instance['status'] for instance in value['instances']]
            except (StageFailure, OSError, ValueError, KeyError) as exc:
                row['reason'] = str(exc)
        records.append(row)
    d.verify_snapshot(progress)
    result = {'schemaVersion': 'riscv2x86.corpus-l1-fragment-observation.v1',
              'corpusProgress': progress, 'contexts': records,
              'scope': 'checked-corpus-contexts-with-separate-fragment-results'}
    project.write(root / 'corpus-fragments.json', result)
    return result
