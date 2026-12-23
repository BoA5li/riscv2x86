"""Original 6A--6F path; real p-code and host binaries, no GMP name rules."""
from copy import deepcopy
from dataclasses import replace
import ctypes
import json
from pathlib import Path
import random
import shutil
import subprocess
from types import SimpleNamespace
import pytest
import pypcode
from riscv2x86_py.schema import load_report
from riscv2x86_py.lift import lift
from riscv2x86_py.ghidra_pythonrun_bridge import PythonRunRegisterNameResolver
from riscv2x86_py.pcode_ir import from_lifted
from riscv2x86_py.cfg import build_cfg_from_blocks
from riscv2x86_py.source_model import build_source_semantic_model
from riscv2x86_py.runtime_facts import TranslationRuntimeFacts
from riscv2x86_py.candidate_plans import generate_candidate_plans
from riscv2x86_py.phase6c_constraints import TargetEnvironment,derive_target_constraints
from riscv2x86_py.phase6d_common import CompilerCapabilityModel,TargetSemanticCatalog,run_semantic_proof_gate
from riscv2x86_py.phase6e_selection import ApprovedTargetLoweringPlan,SelectionTier
from riscv2x86_py.phase6f_contract_registry import GPR_INTEGER_RENDERER_CONTRACT_REGISTRY
from riscv2x86_py.phase6f_renderer import Phase6FRenderRequest,RendererContext,render_approved_target_lowering
from riscv2x86_py import wide_integer_target as target
from .test_native_instance_binding import example
from .test_native_original_pipeline import adapted

REAL_SUBPROCESS_RUN=subprocess.run

HIGH_PRODUCT_ENCODINGS = {False: '33b5c502', True: '3395c502', 'mixed': '33a5c502'}


DIVISION_ENCODINGS = {
    "33c5c502": ("div", "signed_quotient"),
    "33d5c502": ("divu", "unsigned_quotient"),
    "33e5c502": ("rem", "signed_remainder"),
    "33f5c502": ("remu", "unsigned_remainder"),
    "3bc5c502": ("divw", "word_signed_quotient"),
    "3bd5c502": ("divuw", "word_unsigned_quotient"),
    "3be5c502": ("remw", "word_signed_remainder"),
    "3bf5c502": ("remuw", "word_unsigned_remainder"),
}


def binary_example(name, signed, word):
    if word is None:
        mnemonic = {False: "mulhu", True: "mulh", "mixed": "mulhsu"}[signed]
    elif word in DIVISION_ENCODINGS:
        mnemonic = DIVISION_ENCODINGS[word][0]
    else:
        mnemonic = {"3b85c502": "mulw", "3bd5c540": "sraw"}[word]
    constraint = "%r" if mnemonic in ("mulhu", "mulh") else "r"
    return example(name=name, mnemonic=mnemonic, lhs_constraint=constraint)


def build(tmp_path,width=64,mutation=None,*,signed=False,word=None,immediate=False,compiler_immediate=None,literal=False,relocation_free=None):
    if word is None or word in DIVISION_ENCODINGS:
        _, report, _ = binary_example('renamed_real_input', signed, word)
    else:
        _, report, _ = example(name='renamed_real_input')
    f=report['findings'][0];f['fragment']['id']='independent-instance'
    f['fragment']['isVolatile']=True
    if word is not None:
        f['fragment']['inputs'][0]['constraint'] = 'r'
    if literal:
        f['fragment']['inputs'].clear()
    elif compiler_immediate is not None:
        operand = f['fragment']['inputs'][1]
        operand.update(constraint='i', exprText=str(compiler_immediate))
        operand['compilerType'].update(canonicalType='int', widthBits=32, alignmentBytes=4,
                                       isSigned=True, expressionRepeatable=False)
    elif immediate:
        f['fragment']['inputs'].pop()
    if width==32:
        for o in f['fragment']['outputs']+f['fragment']['inputs']:
            o['compilerType'].update(canonicalType='unsigned int',widthBits=32,alignmentBytes=4)
    path=tmp_path/'input.json';path.write_text(json.dumps(report));fragment=load_report(str(path))[0].fragment
    ctx=pypcode.Context('RISCV:LE:'+str(width)+':default');names={}
    for name in ('a0','a1','a2','ra'):
        v=ctx.registers[name];names[('register',v.offset,v.size)]=name
        if word is not None:
            names[('register',v.offset,4)]=name
    lifted=lift(bytes.fromhex(word or HIGH_PRODUCT_ENCODINGS[signed]),xlen=width,
        register_name_resolver=PythonRunRegisterNameResolver(names),require_authoritative_register_names=True)
    assert lifted.ok,lifted.error
    blocks,summary=from_lifted(lifted.insns)
    if mutation:mutation(fragment,blocks)
    count = 1 if literal else 2 if immediate or compiler_immediate is not None else 3
    model=build_source_semantic_model(fragment=fragment,blocks=blocks,cfg=build_cfg_from_blocks(blocks),
        summary=summary,xlen=width,runtime_facts=TranslationRuntimeFacts(
            rv_to_operand_index={f'a{i}':i for i in range(count)},
            operand_width_bits={**{i:width for i in range(count)}, **({2:32} if compiler_immediate is not None else {})},
            immediate_operands={2:compiler_immediate} if compiler_immediate is not None else {},
            text_relocations_absent=relocation_free),
        machine_code=bytes.fromhex(word or HIGH_PRODUCT_ENCODINGS[signed]))
    return model


def lower(model, contract=None, *, immediate_expression="right"):
    env=TargetEnvironment.fixed_sysv_amd64_gnu_att()
    plans=generate_candidate_plans(model)
    if contract is None:
        contract = target.CONTRACT_BY_OPERATION[model.value_operation.kind.value]
    plan=next(p for p in plans if p.metadata.get('renderer_semantic_contract_id')==contract)
    derived=derive_target_constraints(source_model=model,candidate_plan=plan,target_environment=env)
    assert derived.success,derived
    proof=run_semantic_proof_gate(source_model=model,preservation_decision=model.preservation,
        candidate_plan=plan,constraints=derived.constraints,target_environment=env,
        target_semantic_catalog=TargetSemanticCatalog(frozenset({plan.kind}),frozenset({contract}),'wide-test-v1'),
        compiler_capabilities=CompilerCapabilityModel(True,False))
    assert proof.approved,proof
    approved=ApprovedTargetLoweringPlan(plan,derived.constraints,proof,proof.evidence.source_model_id,
        proof.evidence.preservation_decision_id,proof.evidence.target_environment_id,
        'phase6e.semantic-fidelity','1',SelectionTier.X86_INLINE_ASM)
    registered=GPR_INTEGER_RENDERER_CONTRACT_REGISTRY.resolve(approved)
    assert registered is not None
    request=Phase6FRenderRequest(approved,env,RendererContext({plan.plan_id:registered},
        {0:'hi',1:'left',2:immediate_expression}))
    rendered=render_approved_target_lowering(request)
    assert rendered.emitted_text and not rendered.diagnostics
    return rendered.emitted_text,request,registered


@pytest.mark.parametrize('width',[32,64])
def test_actual_pcode_proves_and_renders_original_registered_contract(tmp_path,width):
    model=build(tmp_path,width)
    assert model.value_operation.kind.value=='unsigned_multiply_high'
    assert model.operand_permutations==((0,1,2),(0,2,1))
    assert all(o.compiler_integer_type_complete for o in model.operands.operands)
    assert target.bitvector_lemma(width)
    text,_,_=lower(model)
    assert '"rax", "rdx", "cc"' in text
    assert '__asm__ volatile' in text and '"%r"' not in text


def test_mixed_wide_product_preserves_semantic_input_order(tmp_path):
    def reverse_product_operands(fragment, blocks):
        product = next(op for op in blocks[0].ops if op.opcode == 'INT_MULT')
        product.inputs[:] = product.inputs[::-1]

    model = build(tmp_path, mutation=reverse_product_operands, signed='mixed')
    assert model.value_operation.input_operand_indexes == (1, 2)
    assert model.operand_permutations == ((0, 1, 2),)
    text, _, _ = lower(model)
    assert 'mulq' in text and '"rcx"' in text


@pytest.mark.parametrize('mutation',['sext','low','width','extra-write','missing-type','constraint','extra-op','output-evaluation','input-repeatability'])
def test_wrong_or_incomplete_semantics_are_not_admitted(tmp_path,mutation):
    def change(fragment,blocks):
        ops=blocks[0].ops
        semantic=[o for o in ops if o.opcode!='IMARK']
        if mutation=='sext':semantic[0].opcode='INT_SEXT'  # Existing %r makes mixed semantics inapplicable.
        elif mutation=='low':semantic[-1].inputs[1]=replace(semantic[-1].inputs[1],offset=0)
        elif mutation=='width':semantic[0].output=replace(semantic[0].output,size=8)
        elif mutation=='extra-write':ops.append(deepcopy(semantic[-1]))
        elif mutation=='extra-op':ops.append(deepcopy(semantic[0]))
        elif mutation=='missing-type':fragment.inputs[0].compilerType={}
        elif mutation=='constraint':fragment.inputs[0].constraint='r,m'
        elif mutation=='output-evaluation':fragment.outputs[0].compilerType['sideEffectFree']=False
        elif mutation=='input-repeatability':fragment.inputs[0].compilerType['expressionRepeatable']=False
    model=build(tmp_path,mutation=change)
    assert not target.applicable(model)


def test_proof_and_renderer_reject_forged_resource_contracts(tmp_path):
    model=build(tmp_path);_,request,registered=lower(model)
    changed=replace(registered,payload=replace(registered.payload,register_clobbers=()))
    forged=replace(request,renderer_context=RendererContext({request.approved_plan.plan.plan_id:changed},
        {0:'hi',1:'left',2:'right'}))
    assert render_approved_target_lowering(forged).diagnostics
    assert not target.applicable(replace(model,implicit_state=replace(model.implicit_state,writes_implicit_machine_state=True)))


def test_phase6c_reports_the_exact_failed_wide_integer_operand_check(tmp_path):
    model = build(tmp_path)
    env = TargetEnvironment.fixed_sysv_amd64_gnu_att()
    plan = next(p for p in generate_candidate_plans(model)
                if p.metadata.get('renderer_semantic_contract_id') == target.CONTRACT)
    assert not target.applicability_failures(model)
    assert derive_target_constraints(source_model=model, candidate_plan=plan,
                                     target_environment=env).success

    def change(fragment, blocks):
        fragment.outputs[0].compilerType['sideEffectFree'] = False

    incomplete = build(tmp_path, mutation=change)
    result = derive_target_constraints(source_model=incomplete, candidate_plan=plan, target_environment=env)
    assert not result.success
    assert json.loads(result.details['missingSourceFacts']) == []
    assert json.loads(result.details['wideIntegerApplicabilityFailures']) == [
        'operand:0:output_side_effect_freedom_unconfirmed',
    ]


@pytest.mark.parametrize(("signed", "word"), [
    (False, None), (True, None), ("mixed", None), (False, "3b85c502"),
    (False, "3bd5c540"), *((False, code) for code in DIVISION_ENCODINGS),
])
def test_original_pipeline_reaches_emitted_archive_with_real_lifter(tmp_path,monkeypatch,signed,word):
    run_binary_pipeline(tmp_path, signed, word, monkeypatch)


def run_binary_pipeline(tmp_path, signed, word, monkeypatch=None):
    from riscv2x86_py import pipeline
    from riscv2x86_py.assemble import AssembleResult
    from riscv2x86_py.translation_attempt import load_translation_attempt_archive
    _, report, raw = binary_example("different_owner", signed, word)
    source = tmp_path / "input.i"
    source.write_bytes(raw)
    finding = report["findings"][0]
    fragment = finding["fragment"]
    fragment.update(id="pipeline-instance", fileName=str(source))
    fragment["operandWidthBits"] = {str(i): op["compilerType"]["widthBits"]
        for i, op in enumerate(fragment["outputs"] + fragment["inputs"])}
    finding.update(fileName=str(source), hasRewriteRange=True)
    statement = raw[finding["rewriteBeginOffset"]:finding["rewriteEndOffset"]].decode()
    assert statement == finding["rawSourceText"]
    assert fragment["rawAsmText"] == fragment["asmText"]
    assert f'"{fragment["rawAsmText"]}"' in statement
    for operand in fragment["outputs"] + fragment["inputs"]:
        assert f'"{operand["constraint"]}"({operand["exprText"]})' in statement
    input_path=tmp_path/'report.json';input_path.write_text(json.dumps(report))
    ctx=pypcode.Context('RISCV:LE:64:default');names={}
    for name in ('a0','a1','a2'):
        v=ctx.registers[name];names[('register',v.offset,v.size)]=name
        if word is not None:
            names[('register',v.offset,4)]=name
    if monkeypatch is not None:
        # A complete, fixed instruction with explicit registers and no symbols.
        # Only this fixture supplies the relocation fact; production inspects ELF.
        code = bytes.fromhex(word or HIGH_PRODUCT_ENCODINGS[signed])
        facts = TranslationRuntimeFacts(rv_to_operand_index={'a0': 0, 'a1': 1, 'a2': 2},
            operand_width_bits={0: 64, 1: 64, 2: 64}, text_relocations_absent=True)
        monkeypatch.setattr(pipeline, 'assemble', lambda *a, **kw: AssembleResult(
            True, code, [], translation_runtime_facts=facts))
    output=tmp_path/'translated.json'
    stats=pipeline.run(str(input_path),str(output),register_name_resolver=PythonRunRegisterNameResolver(names),verify_enabled=False)
    archived=load_translation_attempt_archive(str(output)+'.attempts.json')
    assert len(archived.attempts)==1
    assert archived.attempts[0].translation_outcome.value=='emitted',output.read_text()
    value=json.loads(output.read_text())['findings'][0]
    assert value['sourceModelDiagnostics']['valueOperationKind'] == (
        DIVISION_ENCODINGS[word][1] if word in DIVISION_ENCODINGS else
        'word_sar_sign_extend' if word == '3bd5c540' else
        'word_mul_sign_extend' if word is not None else
        'mixed_multiply_high' if signed == 'mixed' else
        'signed_multiply_high' if signed else 'unsigned_multiply_high')
    assert value['sourceModelDiagnostics']['missingSourceFacts']==[]
    assert value['validationOutcome']=='not_verified' and value['publicationOutcome']=='withheld'
    from riscv2x86_py.operand_permutation_proof import consume, FIELD
    approval = value['approvalArtifact']
    if signed == 'mixed' or word is not None:
        assert FIELD not in approval
    else:
        assert consume(approval[FIELD], value['fragment'], approval)['proofIdentity'] == approval['proofIdentity']
    assert value["machineCodeHex"] == (word or HIGH_PRODUCT_ENCODINGS[signed])
    return archived.attempts[0].candidate_replacement


@pytest.mark.parametrize("word", ["33c5c502", "3bf5c502"])
@pytest.mark.parametrize("evidence", [None, False])
def test_division_direct_requires_relocation_evidence(tmp_path, word, evidence):
    def direct_only(fragment, blocks):
        if any(op.opcode == "CBRANCH" for op in blocks[0].ops):
            pytest.skip("conditional lifter has a separate division proof")
    model = build(tmp_path, word=word, relocation_free=evidence, mutation=direct_only)
    assert model.value_operation is None


@pytest.mark.parametrize("mutation", ["operation", "register", "extension"])
def test_division_direct_encoding_and_extension(tmp_path, mutation):
    from riscv2x86_py.division_source import _direct_division
    from riscv2x86_py.source_model import canonicalize_riscv_register_name as canonical
    captured = []

    def inspect(fragment, blocks):
        captured.extend(op for op in blocks[0].instructions[0].ops if op.opcode != "IMARK")

    build(tmp_path, word="3bf5c502", relocation_free=True, mutation=inspect)
    if any(op.opcode == "CBRANCH" for op in captured):
        pytest.skip("conditional lifter has a separate division proof")
    code = bytes.fromhex("3bf5c502")
    assert _direct_division(captured, code, canonical)
    if mutation == "operation":
        code = bytes.fromhex("3be5c502")
    elif mutation == "register":
        code = (int.from_bytes(code, "little") ^ (1 << 15)).to_bytes(4, "little")
    else:
        captured.pop()
    assert _direct_division(captured, code, canonical) is None


def test_physical_adapter_real_pipeline_materializer_and_replay_join(adapted,monkeypatch):
    from riscv2x86_py import pipeline,native_original_pipeline as route
    from riscv2x86_py.assemble import AssembleResult
    root,prepared,_,raw=adapted
    frontend_run=route.subprocess.run
    ctx=pypcode.Context('RISCV:LE:64:default');names={}
    for name in ('a0','a1','a2'):
        v=ctx.registers[name];names[('register',v.offset,v.size)]=name
    resolver=PythonRunRegisterNameResolver(names)
    facts=TranslationRuntimeFacts(rv_to_operand_index={'a0':0,'a1':1,'a2':2},operand_width_bits={0:64,1:64,2:64})
    monkeypatch.setattr(pipeline,'assemble',lambda *a,**kw:AssembleResult(True,bytes.fromhex('33b5c502'),[],translation_runtime_facts=facts))
    def original_backend(command,**kwargs):
        if '--report-json' in command:return frontend_run(command,**kwargs)
        if '--in' in command and 'riscv2x86_py.cli' in command:
            stats=pipeline.run(command[command.index('--in')+1],command[command.index('--out')+1],
                register_name_resolver=resolver,verify_enabled=False)
            return SimpleNamespace(returncode=0,stdout=json.dumps(stats).encode(),stderr=b'')
        return REAL_SUBPROCESS_RUN(command,**kwargs)
    monkeypatch.setattr(route.subprocess,'run',original_backend)
    result=route.translate(root/'prepared/result.json',root/'actual-original')
    assert result['attemptOutcomes']==['emitted']
    candidate=(root/'actual-original/candidate-staging/input.i').read_bytes()
    assert b'mulq' in candidate and b'__asm__("mulhu' not in candidate
    assert Path(prepared['source']['path']).read_bytes()==raw
    assert route.audit(root/'actual-original/result.json',root/'actual-audit')['originalBackendReplayComplete']


@pytest.mark.parametrize('width',[32,64])
@pytest.mark.parametrize('optimization',['-O0','-O2','-O3'])
@pytest.mark.parametrize('signed', [False, True, "mixed"])
def test_host_binary_matches_independent_arbitrary_precision_oracle(tmp_path,width,optimization,signed):
    cc=shutil.which('gcc')
    if not cc:pytest.skip('real host GCC required')
    text,request,registered=lower(build(tmp_path,width,signed=signed))
    typ='unsigned long long' if width==64 else 'unsigned int'
    source=tmp_path/'target.c'
    alias_request=replace(request,renderer_context=RendererContext(
        {request.approved_plan.plan.plan_id:registered},{0:'left',1:'left',2:'right'}))
    alias=render_approved_target_lowering(alias_request).emitted_text
    def indexed_output(fragment, blocks):
        fragment.outputs[0].exprText = 'out[index]'
        fragment.outputs[0].compilerType['expressionRepeatable'] = False
    _, indexed_request, indexed_contract = lower(build(tmp_path, width, indexed_output, signed=signed))
    indexed_request = replace(indexed_request, renderer_context=RendererContext(
        {indexed_request.approved_plan.plan.plan_id: indexed_contract}, {0:'out[index]',1:'left',2:'right'}))
    indexed = render_approved_target_lowering(indexed_request).emitted_text
    assert indexed.count('out[index]') == 1
    # The second function uses exactly the same C variable for input/output.
    source.write_text(f'{typ} eval({typ} left,{typ} right){{{typ} hi; {text} return hi;}}\n'
        f'{typ} eval_alias({typ} left,{typ} right){{{alias} return left;}}\n'
        f'void eval_indexed({typ} *out,int index,{typ} left,{typ} right){{{indexed}}}\n')
    library=tmp_path/'target.so'
    subprocess.run([cc,'-shared','-fPIC',optimization,'-Wall','-Wextra','-Werror',str(source),'-o',str(library)],check=True,capture_output=True)
    loaded=ctypes.CDLL(str(library))
    carrier=ctypes.c_uint64 if width==64 else ctypes.c_uint32
    mask=(1<<width)-1;boundary=[0,1,2,mask,mask-1,1<<(width-1),(1<<(width-1))-1]
    rng=random.Random(721)
    pairs=[(a,b) for a in boundary for b in boundary]+[(rng.getrandbits(width),rng.getrandbits(width)) for _ in range(2048)]
    def interpret(value, is_signed):
        return value - (1 << width) if is_signed and value >> (width - 1) else value

    def expected(a, b):
        return ((interpret(a, bool(signed)) * interpret(b, signed is True)) >> width) & mask

    for name in ('eval','eval_alias'):
        fn=getattr(loaded,name);fn.argtypes=[carrier,carrier];fn.restype=carrier
        for a,b in pairs:assert fn(a,b)==expected(a, b)
    fn = loaded.eval_indexed
    fn.argtypes = [ctypes.POINTER(carrier), ctypes.c_int, carrier, carrier]
    fn.restype = None
    for a,b in pairs:
        out = (carrier * 3)(5, 6, 7)
        fn(out, 1, a, b)
        assert list(out) == [5, expected(a, b), 7]

@pytest.mark.parametrize(('encoding', 'operation', 'apply', 'immediate'), [
    ('3b85c500', 'word_add_sign_extend', lambda a, b: a + b, None),
    ('3b85c540', 'word_sub_sign_extend', lambda a, b: a - b, None),
    ('3b85c502', 'word_mul_sign_extend', lambda a, b: a * b, None),
    ('1b85b5ff', 'word_add_sign_extend', lambda a, b: a + b, -5),
    ('3b95c500', 'word_shl_sign_extend', lambda a, b: a << (b & 31), None),
    ('3bd5c500', 'word_shr_sign_extend', lambda a, b: (a & 0xffffffff) >> (b & 31), None),
    ('3bd5c540', 'word_sar_sign_extend', lambda a, b: ctypes.c_int32(a).value >> (b & 31), None),
    ('1b955500', 'word_shl_sign_extend', lambda a, b: a << b, 5),
    ('1bd55500', 'word_shr_sign_extend', lambda a, b: (a & 0xffffffff) >> b, 5),
    ('1bd55540', 'word_sar_sign_extend', lambda a, b: ctypes.c_int32(a).value >> b, 5),
    ('1b850580', 'word_add_sign_extend', lambda a, b: a + b, -2048),
    ('1b85f57f', 'word_add_sign_extend', lambda a, b: a + b, 2047),
    ('1b950500', 'word_shl_sign_extend', lambda a, b: a << b, 0),
    ('1b95f501', 'word_shl_sign_extend', lambda a, b: a << b, 31),
    ('1bd50500', 'word_shr_sign_extend', lambda a, b: (a & 0xffffffff) >> b, 0),
    ('1bd5f501', 'word_shr_sign_extend', lambda a, b: (a & 0xffffffff) >> b, 31),
    ('1bd50540', 'word_sar_sign_extend', lambda a, b: ctypes.c_int32(a).value >> b, 0),
    ('1bd5f541', 'word_sar_sign_extend', lambda a, b: ctypes.c_int32(a).value >> b, 31),
])
@pytest.mark.parametrize("via_compiler", [False, True])
def test_word_binary_extends_low_result(tmp_path, encoding, operation, apply, immediate, via_compiler):
    if via_compiler and immediate is None:
        pytest.skip("register-only form already exercised")
    model = build(tmp_path, word=encoding, immediate=immediate is not None,
                  compiler_immediate=immediate if via_compiler else None)
    assert model.value_operation.immediate_value == immediate
    assert model.value_operation.kind.value == operation
    text, _, _ = lower(model, immediate_expression=str(immediate) if via_compiler else "right")
    if via_compiler:
        assert f'"i"({immediate})' in text
    cc = shutil.which('gcc')
    if not cc:
        pytest.skip('real host GCC required')
    source = tmp_path / 'target.c'
    library = tmp_path / 'target.so'
    source.write_text(f'unsigned long eval(unsigned long left, unsigned long right) {{'
                      f'unsigned long hi; (void)right; {text} return hi; }}')
    subprocess.run([cc, '-shared', '-fPIC', '-O2', '-Wall', '-Werror',
                    str(source), '-o', str(library)], check=True, capture_output=True)
    fn = ctypes.CDLL(str(library)).eval
    fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    fn.restype = ctypes.c_uint64
    boundaries = [0, 1, 2, 0x7fffffff, 0x80000000, 0xffffffff, 0xabcdef0180000001]
    rng = random.Random(197)
    pairs = [(a, b) for a in boundaries for b in boundaries]
    pairs.extend((rng.getrandbits(64), rng.getrandbits(64)) for _ in range(1024))
    for a, b in pairs:
        expected = ctypes.c_uint64(ctypes.c_int32(apply(a, b if immediate is None else immediate)).value).value
        assert fn(a, b) == expected

def test_word_shift_requires_architectural_count_mask(tmp_path):
    def wrong_mask(fragment, blocks):
        mask = next(op for op in blocks[0].ops if op.opcode == "INT_AND")
        mask.inputs[1] = replace(mask.inputs[1], offset=63)

    model = build(tmp_path, mutation=wrong_mask, word="3b95c500")
    assert model.value_operation is None
    assert not target.applicable(model)

def test_word_compiler_immediate_must_match_the_decoded_operation(tmp_path):
    model = build(tmp_path, word="1b955500", compiler_immediate=6)
    assert model.value_operation is None

def test_word_compiler_immediate_with_side_effects_is_rejected(tmp_path):
    def mark_side_effect(fragment, blocks):
        fragment.inputs[1].compilerType["sideEffectFree"] = False

    model = build(tmp_path, word="1b955500", compiler_immediate=5, mutation=mark_side_effect)
    assert "compiler_immediate_binding_mismatch" in target.applicability_failures(model)


@pytest.mark.parametrize("word", DIVISION_ENCODINGS)
def test_division_real_assembly_and_execution(tmp_path, word):
    """Actual assembler, lift, proof, renderer, archive and two native compilers."""
    import platform
    from riscv2x86_py.assemble import _find_llvm_mc, _find_llvm_objdump
    if not _find_llvm_mc() or not _find_llvm_objdump():
        pytest.skip("LLVM assembler and objdump required")
    replacement = run_binary_pipeline(tmp_path, False, word)
    assert replacement
    if platform.machine() != "x86_64" or not all(shutil.which(t) for t in
            ("gcc", "riscv64-linux-gnu-gcc", "qemu-riscv64")):
        pytest.skip("dual-ISA execution requires x86-64 GCC, RISC-V GCC and QEMU")
    _, report, raw = binary_example("different_owner", False, word)
    finding = report["findings"][0]
    start, end = finding["rewriteBeginOffset"], finding["rewriteEndOffset"]
    driver = b"""
extern int printf(const char *, ...);
int main(void) {
    unsigned long v[] = {0, 1, 2, 3, -1UL, -7UL, 1UL<<63, (1UL<<63)-1,
                         1UL<<31, (1UL<<31)-1, 0xffffffffUL, 0x100000000UL, 0xabcdef0180000001UL};
    unsigned n = sizeof v / sizeof v[0];
    for (unsigned i=0; i<n; i++)
        for (unsigned j=0; j<n; j++)
            printf("%016lx\\n", different_owner(v[i],v[j]));
    return 0;
}
"""
    outputs = []
    for side, content, compiler, runner in (
            ("source", raw, ["riscv64-linux-gnu-gcc", "-march=rv64gc", "-mabi=lp64d", "-static"],
             ["qemu-riscv64"]),
            ("target", raw[:start] + replacement.encode() + raw[end:], ["gcc"], [])):
        source = tmp_path / (side + ".c")
        exe = tmp_path / side
        source.write_bytes(content + driver)
        subprocess.run([*compiler, "-std=gnu11", "-O2", source, "-o", exe], check=True, timeout=60)
        outputs.append(subprocess.check_output([*runner, exe], timeout=30))
    assert len(outputs[0].splitlines()) == 169
    assert outputs[0] == outputs[1]


@pytest.mark.parametrize("word", DIVISION_ENCODINGS)
def test_division_rejects_unproved_operand_swap(tmp_path, word):
    def swap_constraint(fragment, blocks):
        fragment.inputs[0].constraint = "%r"

    model = build(tmp_path, word=word, relocation_free=True, mutation=swap_constraint)
    assert not target.applicable(model)
