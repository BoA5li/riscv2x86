"""Real decoded control/SP counterexamples; never a full program proof."""
from copy import deepcopy
from pathlib import Path
import shutil
import subprocess

import pytest

from riscv2x86_py import program_machine_inventory as inventory
from riscv2x86_py import program_machine_cfg as cfg
from .test_program_machine_inventory import rv_elf
from .test_program_machine_inventory import machine_project
from .test_native_project_evaluation import toy_project
from .test_native_captured_deployment import captured


def native(tmp_path, body):
    cc = shutil.which('gcc')
    if cc is None:
        pytest.skip('native GNU assembler/linker required')
    source = tmp_path / 'body.S'; image = tmp_path / 'body.so'
    source.write_text('.text\n.globl subject\n.type subject,@function\nsubject:\n' + body +
                      '\n.size subject,.-subject\n.globl other\n.type other,@function\n'
                      'other: ret\n.size other,.-other\n.section .note.GNU-stack,"",@progbits\n')
    subprocess.run([cc, '-shared', '-fPIC', str(source), '-o', str(image)],
                   check=True, capture_output=True)
    return inventory.derive(image.read_bytes(), 'subject')


@pytest.mark.parametrize('body', [
    'ret', 'push %rbp\nmov %rsp,%rbp\nsub $16,%rsp\nmov %rbp,%rsp\npop %rbp\nret',
    'test %edi,%edi\nje 1f\nsub $16,%rsp\nadd $16,%rsp\n1: ret',
    'test %edi,%edi\ncmovne %rdi,%rax\nret',
    'bsf %rdi,%rax\nret', 'rep movsb\nret',
])
def test_real_native_paths_prove_only_normal_stack_offset(tmp_path, body):
    result = native(tmp_path, body)
    facts = result['machineControlPrerequisites']
    assert facts['normalControlFlowClosed'] and facts['stackPointerRelationChecked']
    assert all(r['postInstructionSpOffset'] == 8 for r in facts['returnSites'])
    assert not facts['machineAbiClosureVerified']
    assert not facts['calleeSavedRegistersVerified']
    assert not result['machineAbiClosureVerified'] and not result['controlFlowGraphVerified']


@pytest.mark.parametrize('body', [
    'sub $8,%rsp\nret',
    'test %edi,%edi\nje 1f\nsub $16,%rsp\n1: ret',
    'mov %edi,%esp\nret', 'mov (%rdi),%rsp\nret',
])
def test_real_stack_corruption_and_partial_register_writes_cannot_pass(tmp_path, body):
    facts = native(tmp_path, body)['machineControlPrerequisites']
    assert not facts['stackPointerRelationChecked']
    assert 'MACHINE_FRAME_RETURN_STACK_OFFSET_UNPROVEN' in facts['stackReasonCodes']


@pytest.mark.parametrize('body,reason', [
    ('sub $8,%rsp\ncall other@PLT\nadd $8,%rsp\nret', 'MACHINE_CFG_CALL_EFFECT_CONTRACT_REQUIRED'),
    ('jmp *%rdi', 'MACHINE_CFG_UNRESOLVED_CONTROL_EFFECT'),
    ('jmp other@PLT', 'MACHINE_CFG_EXTERNAL_TRANSFER_CONTRACT_REQUIRED'),
    ('ud2', 'MACHINE_CFG_UNRESOLVED_CONTROL_EFFECT'),
])
def test_calls_indirection_tail_branches_and_traps_remain_obligations(tmp_path, body, reason):
    facts = native(tmp_path, body)['machineControlPrerequisites']
    assert reason in facts['reasonCodes']
    assert not facts['normalControlFlowClosed'] and not facts['stackPointerRelationChecked']


def test_native_padding_after_return_is_not_execution_evidence(tmp_path):
    result = native(tmp_path, 'ret\n.rept 20\nnop\n.endr')
    facts = result['machineControlPrerequisites']
    assert facts['normalControlFlowClosed'] and facts['stackPointerRelationChecked']
    assert len(facts['unreachableDecodedInstructionAddresses']) == 20
    assert not facts['canonicalInstructionCoverageVerified']


@pytest.mark.parametrize('code,balanced', [
    ('1305150067800000', True),  # leaf with no explicit SP operands
    ('130101ff1301010167800000', True),
    ('130101ff67800000', False),
])
def test_actual_rv_decode_preserves_signed_affine_constants(code, balanced):
    result = inventory.derive(rv_elf(bytes.fromhex(code)), 'rv')
    facts = result['machineControlPrerequisites']
    assert facts['normalControlFlowClosed']
    assert facts['stackPointerRelationChecked'] is balanced
    assert not result['machineAbiClosureVerified']


def var(space, offset, size=8, name=None):
    return {'space': space, 'offset': offset, 'size': size, 'registerName': name}


def op(code, inputs=(), output=None):
    return {'opcode': code, 'inputs': list(inputs), 'output': output}


def row(ops):
    return {'address': 4096, 'size': 4, 'bytes': '00000000', 'structuredPcode': ops}


def test_local_pcode_branch_is_not_a_machine_address_and_backedge_widens():
    sp = var('register', 16, name='sp')
    operations = [op('INT_SUB', [sp, var('const', 16)], sp),
                  op('CBRANCH', [var('const', -1), var('register', 128, 1)]),
                  op('RETURN', [var('register', 8)])]
    result = cfg.analyze([row(operations)], 4096, 4100, 243,
                         decode_complete=True, stack_register=sp)
    assert result['normalControlFlowClosed']
    assert any(e['target'] == [4096, 0] and e['kind'] == 'branch' for e in result['edges'])
    assert result['returnSites'][0]['postInstructionSpOffset'] is None
    assert not result['stackPointerRelationChecked']


def test_missing_local_target_and_machine_boundary_are_not_silently_dropped():
    for dest in [var('const', -100), var('ram', 4098)]:
        result = cfg.analyze([row([op('BRANCH', [dest])])], 4096, 4100, 243, decode_complete=True)
        assert not result['normalControlFlowClosed'] and result['reasonCodes']


def test_budget_and_partial_decode_cannot_produce_positive_frame(monkeypatch):
    sp = var('register', 16, name='sp')
    data = [row([op('RETURN', [var('register', 8)])])]
    assert not cfg.analyze(data, 4096, 4100, 243, decode_complete=False,
                           stack_register=sp)['stackPointerRelationChecked']
    monkeypatch.setattr(cfg, 'MAX_STEPS', 0)
    result = cfg.analyze(data, 4096, 4100, 243, decode_complete=True, stack_register=sp)
    assert 'MACHINE_CFG_DATAFLOW_BUDGET_EXCEEDED' in result['reasonCodes']
    assert not result['stackPointerRelationChecked']


def test_constants_and_sp_aliases_do_not_leak_across_instruction_temporaries():
    sp = var('register', 16, name='sp'); temp = var('unique', 100)
    first = row([op('COPY', [sp], temp)])
    second = {'address': 4100, 'size': 4, 'bytes': '00000000', 'structuredPcode': [
        op('COPY', [temp], sp), op('RETURN', [var('register', 8)])]}
    result = cfg.analyze([first, second], 4096, 4104, 243,
                         decode_complete=True, stack_register=sp)
    assert not result['stackPointerRelationChecked']


def analysis_manifest(machine_project):
    import json
    from riscv2x86_py import native_captured_deployment as d
    root, _, spec, _, builds = machine_project
    # Only a historical byte selector, not a current project validation fixture.
    spec = dict(spec, schemaVersion='riscv2x86.original-project-evaluation.v1')
    spec = d.seal({k: v for k, v in spec.items() if k != 'projectEvaluationIdentity'}, 'projectEvaluationIdentity')
    specfile = root / 'retained-selector-project.json'
    specfile.write_text(json.dumps(spec))
    rows = [dict(d.snapshot(specfile), roles=['project'])]
    for side in ('source', 'target'):
        build = dict(builds[side], projectEvaluationIdentity=spec['projectEvaluationIdentity'])
        build = d.seal({k: v for k, v in build.items() if k != 'projectBuildIdentity'}, 'projectBuildIdentity')
        path = root / ('retained-selector-' + side + '.json'); path.write_text(json.dumps(build))
        rows.append(dict(d.snapshot(path),
                         roles=[side + '-build-receipt']))
    manifest = root / 'analysis-manifest.json'
    manifest.write_text(json.dumps({'schemaVersion': 'riscv2x86.program-proof-analysis-inputs.v1',
        'scope': 'retained-byte-analysis-inputs-not-current-validation-or-proof', 'files': rows}))
    return manifest


def test_retained_analysis_rederives_graph_and_never_runs_programs(machine_project, monkeypatch):
    from riscv2x86_py import program_machine_prerequisites as analysis
    from riscv2x86_py import native_captured_deployment as d
    manifest = analysis_manifest(machine_project)
    def forbidden(*args, **kwargs):
        raise AssertionError('analysis must not execute a compiler or program')
    monkeypatch.setattr(subprocess, 'run', forbidden)
    output = manifest.parent / 'analysis.json'
    value = analysis.acquire(manifest, 'value', output)
    assert analysis.check(output) == value
    assert not value['historicalVerifierAcceptedAsCurrent'] and not value['programProofProduced']
    assert all(f['facts']['machineControlPrerequisites']['stackPointerRelationChecked'] for f in value['functions'])
    with pytest.raises(FileExistsError):
        analysis.acquire(manifest, 'value', output)
    value['functions'][0]['facts']['machineControlPrerequisites']['stackPointerRelationChecked'] = False
    dbody = {k: v for k, v in value.items() if k != 'analysisIdentity'}
    output.write_text(__import__('json').dumps(d.seal(dbody, 'analysisIdentity')))
    with pytest.raises(ValueError, match='REDERIVATION_MISMATCH'):
        analysis.check(output)


def test_changed_retained_image_and_ambiguous_manifest_roles_reject(machine_project):
    import json
    from riscv2x86_py import program_machine_prerequisites as analysis
    manifest = analysis_manifest(machine_project)
    data = json.loads(manifest.read_text())
    data['files'].append(deepcopy(data['files'][0]))
    manifest.write_text(json.dumps(data))
    with pytest.raises(ValueError, match='ROLE_NOT_UNIQUE'):
        analysis.derive(manifest, 'value')
    data['files'].pop(); manifest.write_text(json.dumps(data))
    path = Path(machine_project[-1]['source']['library']['path'])
    before = path.stat(); raw = path.read_bytes()
    path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    __import__('os').utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    with pytest.raises(ValueError, match='INPUT_CHANGED'):
        analysis.derive(manifest, 'value')


def test_cli_replay_is_identical_with_and_without_cache(machine_project):
    import json
    import os
    import sys
    manifest = analysis_manifest(machine_project)
    root = Path(__file__).resolve().parents[2]
    cli = root / 'experiment/analyze_program_machine.py'
    report = manifest.parent / 'cli-analysis.json'
    environment = dict(os.environ, PYTHONPATH=str(root / 'pytools'), PYTHONDONTWRITEBYTECODE='1')
    def run(*args):
        return subprocess.run([sys.executable, str(cli), *map(str, args)],
            env=environment, capture_output=True, text=True, timeout=60)
    acquired = run('--manifest', manifest, '--function', 'value', '--output', report)
    assert acquired.returncode == 0, acquired.stdout + acquired.stderr
    cached = run('--check', report, '--profile-output', manifest.parent / 'cached-profile.json')
    uncached = run('--check', report, '--verification-cache-mib', 0,
                   '--profile-output', manifest.parent / 'uncached-profile.json')
    assert cached.returncode == uncached.returncode == 0, cached.stdout + uncached.stdout
    assert cached.stdout == uncached.stdout == acquired.stdout
    assert json.loads(cached.stdout)['semanticApproval'] is False
    for name in ('cached-profile.json', 'uncached-profile.json'):
        assert json.loads((manifest.parent / name).read_text())['retainedCacheBytes'] == 0
