import json
import pytest
from riscv2x86_py import l2_compiler_interface as interface, l2_fence_interface as fence
from riscv2x86_py.phase6f_renderer import GnuAsmNode, _serialize_asm
from .test_l3_fence_trace import fixture
from .test_static_discovery import Request, registry


def subject(tmp_path):
    f, functions = fixture(tmp_path)
    f['approvalArtifact']['l2PatternKind'] = 'fence'
    f['fragment'].update(isVolatile=True, clobbers=['memory'])
    f['machineCodeHex'] = '0f003003'
    return f, functions, _serialize_asm(GnuAsmNode('mfence',True,(),(),('memory',)),is_goto=False)


@pytest.mark.parametrize('patterns', [
    ['memory_load','fence','scalar','memory_store'],
    ['memory_load','scalar','memory_store','fence','memory_load'],
    ['fence','memory_load','fence'], ['fence']])
def test_dispatch(tmp_path,patterns):
    providers = registry()
    req = Request({'validators':{'L2':{'type':'requirement-driven','config':providers}}},
                  ('riscv2x86_py.automatic_translation_command',),{},'program')
    path = tmp_path/'renamed.json'
    rows = [subject(tmp_path)[0] if k=='fence' else dict(
        translationOutcome='emitted',approvalArtifact=dict(l2PatternKind=k)) for k in patterns]
    path.write_text(json.dumps({'findings':rows}))
    assert interface.enabled(interface.resolve_automatic(req,path))
    providers['providers'][0]['bindingKind']='explicit'
    assert interface.resolve_automatic(req,path) is req


@pytest.mark.parametrize('fault', ['none','facts','proof','sidecar','source','clobber','volatile',
                                   'operand','goto','target','instruction','contract','partial','relation'])
def test_contract(tmp_path,fault):
    f, functions, replacement = subject(tmp_path)
    a, frag = f['approvalArtifact'], f['fragment']
    if fault=='facts': del a['l2FenceProofFacts']
    if fault=='proof': a['l2EffectProofFacts']['proofIdentity']='foreign'
    if fault=='sidecar': del a['l2AuthoritySidecar']
    if fault=='source': frag['id']='foreign'
    if fault=='clobber': frag['clobbers']=[]
    if fault=='volatile': frag['isVolatile']=False
    if fault=='operand': frag['inputs']=[{}]
    if fault=='goto': frag['hasAsmGoto']=True
    if fault=='target': replacement=replacement.replace('mfence','nop')
    if fault=='instruction': f['machineCodeHex']='0f100000'
    if fault=='partial': f['machineCodeHex']='0f001002'
    if fault=='contract': a['rendererSemanticContractId']='unknown'
    if fault=='relation': a['l2FenceProofFacts']['relationKind']='strengthened'
    if fault=='none':
        assert fence.check_contract(f,functions,replacement).startswith('sha256:')
    else:
        with pytest.raises(ValueError):
            fence.check_contract(f,functions,replacement)


@pytest.mark.parametrize('fault', [
    'none', 'duplicate', 'digest', 'function', 'fragment', 'volatile', 'operand',
    'clobber', 'goto', 'partial', 'instruction', 'proof', 'shell', 'contract'])
def test_static_fence_in_parameterized_function(tmp_path, fault):
    from riscv2x86_py.automatic_l2_authority import _fence_authority
    f, functions, replacement = subject(tmp_path)
    fn, frag, approval = functions[0], f['fragment'], f['approvalArtifact']
    fn.update(arity=2, parameterTypes=['unsigned', 'unsigned'], returnType='unsigned')
    fn.pop('compilerAtomicFunctionScope', None)
    side = approval.pop('l2AuthoritySidecar')
    if fault == 'duplicate': functions.append(dict(fn))
    if fault == 'digest': fn['sourceDigest'] = 'foreign'
    if fault == 'function': fn['functionId'] = 'foreign'
    if fault == 'fragment': frag['compilerFragmentAuthority']['fragmentId'] = 'foreign'
    if fault == 'volatile': frag['isVolatile'] = False
    if fault == 'operand': frag['inputs'] = [{}]
    if fault == 'clobber': frag['clobbers'] = []
    if fault == 'goto': frag['hasAsmGoto'] = True
    if fault == 'partial': f['machineCodeHex'] = '0f001002'
    if fault == 'instruction': f['machineCodeHex'] = '0f100000'
    if fault == 'proof': del approval['l2FenceProofFacts']
    if fault == 'shell': approval['shellSemanticsPreserved'] = False
    if fault == 'contract': approval['rendererSemanticContractId'] = 'unknown'
    from riscv2x86_py.l3_trace_support import identity
    rebuilt = _fence_authority(f, functions, identity('frontend'))
    if fault != 'none':
        assert rebuilt is None
        return
    assert rebuilt.to_dict() == side
    from riscv2x86_py.automatic_l2_authority import materialize_automatic_l2_authority
    frontend = tmp_path / 'frontend'
    frontend.write_bytes(b'frontend')
    assert materialize_automatic_l2_authority({'findings': [f]}, functions, frontend) == 1
    assert approval['l2MaterializationDecision']['shellComplete'] is True
    assert approval['l2MaterializationDecision']['executable'] is True
    assert fence.check_contract(f, functions, replacement).startswith('sha256:')
