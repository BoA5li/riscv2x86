import json
import shutil
import pytest
from riscv2x86_py import l3_bound_observer as obs
from riscv2x86_py import l3_mechanism_selection as selection


def test_profiles_do_not_mix():
    assert selection.local_policy({'projection'})
    assert selection.local_policy({'local-lrsc','local-atomic'})
    assert not selection.local_policy({'control','memory'})
    for other in ('atomic','memory','joint','local-atomic'):
        with pytest.raises(ValueError):
            selection.local_policy({'projection',other})


@pytest.mark.parametrize('change',['none','address','command','digest','binary','footer','stdout'])
def test_raw_replay(tmp_path,monkeypatch,change):
    model = dict(domain='declared-array',objectBytes=16,objectIdentity=obs.identity(1),
                 expressionIdentity=obs.identity(2),accesses=[dict(kind='load',operand=0,widthBytes=4,offset=0)])
    plan = dict(start=17,end=18,anchorPC=16,anchorOffset=-16,objectOffset=-32,pcs=[16,17])
    region = dict(start=16,end=18,exits=[18])
    monkeypatch.setattr(obs,'build',lambda *a:(plan,region,1))
    backend = dict(plugin='plugin',targetExecutor='qemu',targetRunnerArguments=[],backendIdentity=obs.identity(0))
    work = tmp_path/'target'/'capture'
    work.mkdir(parents=True)
    binary = work.parent/'marked'
    binary.write_bytes(open('/bin/true','rb').read())
    temp = tmp_path/'replay'
    (temp/'target').mkdir(parents=True)
    shutil.copy('/bin/false' if change=='binary' else binary,temp/'target'/'marked')
    token = 'a'*64
    trace = work/'guest-trace.log'
    command = work/'execute.command.json'
    raw = f'H 2 {token} x86_64 10 12\nB 0 10\nP 0 0 10\nM 0 0 10 ff0 8 W\nP 1 0 11\nM 1 0 11 fe0 4 R\nX 0 12\nF 1 1 2 2 0\n'
    if change=='address':
        raw = raw.replace('fe0','fe4')
    trace.write_text(raw.split('F ')[0] if change=='footer' else raw)
    argv = obs.control.command(backend,'target',binary,region,trace,token)
    stdout = '0 0000000000000000 0000000000000000\n'
    command.write_text(json.dumps(dict(command=argv,returnCode=False if change=='command' else 0,
        stdout='' if change=='stdout' else stdout,stderr='',timedOut=False)))
    receipt = dict(token=token,rawTracePath=str(trace),rawTraceDigest=obs.digest(trace),
                   commandRecordDigest=obs.digest(command))
    if change=='digest':
        trace.write_text(raw+'\n')
    def replay():
        return obs.observe(temp,tmp_path,'target',backend,obs.control,None,model,b'',None,receipt)
    if change=='none':
        assert replay()['facts']['bases']==[0xfe0]
    else:
        with pytest.raises(ValueError):
            replay()


def test_missing_prerequisites_do_not_prepare():
    from types import SimpleNamespace
    context=SimpleNamespace(source=None,target=None,validate=lambda *args:None)
    with pytest.raises(ValueError,match='PREREQUISITES'):
        obs.evaluate({}, {}, '', context, None, {}, [], '')


def test_rebuild_projection_from_another_path(tmp_path):
    from types import SimpleNamespace
    from riscv2x86_py.compiler_memory_signature import type_fact
    pytest.importorskip('elftools')
    if not shutil.which('gcc') or not shutil.which('objdump'):
        pytest.skip('GNU toolchain required')
    obj = obs.identity('local')
    fn = dict(name='test_read',l2OperandBoundary=dict(declarations={obj:dict(name='values')}),
              compilerMemoryCallSignature=dict(result=type_fact('unsigned long'),
              parameters=[type_fact(t) for t in ('unsigned long','unsigned long','unsigned long *')]))
    model = dict(domain='declared-array',objectBytes=4,objectIdentity=obj,expressionIdentity=obs.identity(2),
                 accesses=[dict(kind='load',offset=2,widthBytes=2,operand=1)])
    code = b'''unsigned long test_read(unsigned long a,unsigned long b,unsigned long *p){
        unsigned short values[2]={a,b}; unsigned long out;
        __asm__("movzwq %1,%q0":"=r"(out):"m"(values[1]));
        return out;
    }'''
    (tmp_path/'a.c').write_bytes(code)
    obs.run(['gcc','-O0','-c','a.c','-o','actual.o'],tmp_path,'compile')
    artifact=SimpleNamespace(artifact_path=tmp_path/'actual.o')
    def compile_side(name,code):
        root=tmp_path/name
        root.mkdir()
        return obs.build(root,'target',dict(targetCompiler='gcc'),obs.control,fn,model,code,artifact)
    assert compile_side('one',code)==compile_side('other-directory',code)
    with pytest.raises(ValueError, match='FUNCTION_BYTES'):
        compile_side('changed',code.replace(b'return out;',b'return out+1;'))


@pytest.mark.parametrize('change', ['none','output','token','artifact'])
def test_dimension_closure(tmp_path,monkeypatch,change):
    from types import SimpleNamespace as NS
    from riscv2x86_py.translation_validation import ProgramArtifact
    from riscv2x86_py.l3_evidence_closure import validate_fragment_against_requirement
    path=tmp_path/'binary'
    path.write_bytes(b'test')
    def program(side):
        return ProgramArtifact(side,str(path),'executable',obs.digest(path),obs.identity(side))
    context=obs.L3ExecutionContext.create(program('source'),program('target'))
    req=dict(fragmentId='fragment',programId='program',eligibilityStatus='eligible',
             profileIdentity=obs.identity('profile'),requirementIdentity=obs.identity('req'),
             requiredProperties=[dict(propertyId='memory.fragment-access',dimension='access_pattern',unit='fragment')])
    prior=tuple(NS(level=obs.ValidationLevel('L'+str(i)),status=obs.ValidationStatus.VERIFIED,
                   evidence_identity=obs.identity(i)) for i in range(3))
    monkeypatch.setattr(obs,'resolve',lambda *a:('projection',{},{}))
    selected=dict(path=str(path),backendIdentity=obs.identity('backend'),digest=obs.digest(path))
    monkeypatch.setattr(obs.control,'validate',lambda *a:selected)
    def capture(root,location,side,*args):
        if change=='artifact':
            path.write_bytes(b'changed')
        return dict(environment={'side':side},result={},stdout=side if change=='output' else 'ok',
                    receipt=dict(token='same' if change=='token' else side))
    monkeypatch.setattr(obs,'observe',capture)
    def execute():
        return obs.evaluate(dict(source=str(path),target=str(path)),dict(projection=selected),
                            str(tmp_path),context,NS(identity=obs.identity('artifact')),req,prior,
                            'compiler-and-c-interface')
    if change in ('token','artifact'):
        with pytest.raises(ValueError,match='REUSED_TOKEN|artifact-changed'):
            execute()
    else:
        detail=execute()
        reports=detail['platformReports']
        fragment=validate_fragment_against_requirement(detail['fragmentResult'],req,
            source_report=reports['source'],target_report=reports['target'])
        assert fragment['status']==('verified' if change=='none' else 'failed')


def test_guard_relocation_binding(tmp_path):
    (tmp_path/'probe.c').write_text("""
    __attribute__((noinline)) int checked(int a) {
        volatile int data[2] = {a, a+1};
        return data[0];
    }
    int main(void) { return checked(1); }
    """)
    obs.run(['gcc','-O0','-fstack-protector-strong','-fplt','-c','probe.c','-o','probe.o'],
            tmp_path,'compile')
    obs.run(['gcc','-no-pie','probe.o','-o','probe'],tmp_path,'link')
    obj, exe = obs.Elf(tmp_path/'probe.o'), obs.Elf(tmp_path/'probe')
    start, _, idx, _ = obj.symbol('checked')
    base, size, dest, _ = exe.symbol('checked')
    region = dict(start=base, end=base+1)
    def matches():
        return obs._function_matches(obj, exe, 'checked', region)
    assert obj.code('checked') != exe.code('checked') and matches()
    rel = next(s for s in obj.sections if s[1] == 4 and s[7] == idx)
    off, info, add = next(obs._rela(obj, rel))
    assert info & 0xffffffff == 4 and add == -4
    assert not obs._function_matches(obj, exe, 'checked', dict(start=base,end=base+size))
    text = exe.sections[dest]
    first = text[4] + base - text[3]
    call = first + off - start
    slot = next(s for s in exe.sections if s[1] == 4 and s[2] & 2
                and any(i & 0xffffffff == 7 for _,i,_ in obs._rela(exe,s)))
    for elf, at in [(obj,rel[4]), (obj,rel[4]+8), (obj,rel[4]+16),
                    (obj,obj.data.index(b'__stack_chk_fail\0')),
                    (exe,first), (exe,call), (exe,slot[4]+8),
                    (exe,exe.data.index(b'__stack_chk_fail\0'))]:
        original = elf.data
        elf.data = original[:at]+bytes([original[at]^1])+original[at+1:]
        assert not matches()
        elf.data = original


@pytest.mark.parametrize('rv', [False, True], ids=['pie', 'rv64'])
def test_projection_stack_protector(tmp_path, rv):
    cc = 'riscv64-linux-gnu-gcc' if rv else 'gcc'
    if not shutil.which(cc):
        pytest.skip(cc + ' unavailable')
    (tmp_path/'input.c').write_text("""
    int checked(int a) {
        volatile int x[2] = {a, a + 1};
        return x[0];
    }
    int main(void) { return checked(1); }
    """)
    flags = [cc, '-O0', '-fstack-protector-strong']
    if rv:
        flags += ['-march=rv64gc', '-mabi=lp64d', '-fno-pic', '-fno-pie']
    obs.run([*flags, *(['-c'] if rv else ['-fPIE','-pie']), 'input.c','-o','original'],
            tmp_path,'original-build')
    obs.run([*flags, *(['-Wl,--no-relax'] if rv else ['-fPIC']), '-no-pie',
             'input.c','-o','marked'],tmp_path,'marked-build')
    original, linked = (obs.Elf(tmp_path/p) for p in ('original','marked'))
    base, size, idx, _ = linked.symbol('checked')
    # Derive the positive window independently of the relocation validator.
    tool = 'riscv64-linux-gnu-objdump' if rv else 'objdump'
    listing = obs.run([tool, '-w', '-d', 'marked'], tmp_path, 'listing').stdout
    rows = obs.instructions(linked, 'checked', listing)
    first_length = rows[1][0] - base
    def match(length=first_length):
        return obs._function_matches(original, linked, 'checked', dict(start=base,end=base+length))
    assert original.code('checked') != linked.code('checked')
    assert match()
    assert not match(size)
    if rv:
        assert first_length in (2, 4)
        assert not match(1)
    data = linked.data
    section = linked.sections[idx]
    start = section[4] + base - section[3]
    for at in [start, data.index(b'__stack_chk_fail\0')]:
        altered = data[:at] + bytes([data[at]^1]) + data[at+1:]
        linked.data = altered
        linked.path.write_bytes(altered)
        assert not match()
        linked.data = data
        linked.path.write_bytes(data)


def test_rv_guard_link_replay(monkeypatch):
    from struct import pack
    from types import SimpleNamespace
    from riscv2x86_py import l3_projection_link as link

    class Section(dict):
        pass

    guard = SimpleNamespace(name='__stack_chk_guard')
    fail = SimpleNamespace(name='__stack_chk_fail')
    class Symbol(dict):
        pass
    def symbol(i):
        s = Symbol(st_shndx='SHN_UNDEF', st_info={'bind':'STB_GLOBAL'},
                   st_other={'visibility':'STV_DEFAULT'}, st_value=0, st_size=0)
        s.name = {1: guard.name, 2: fail.name}[i]
        return s

    table = Section(sh_type='SHT_SYMTAB')
    table.get_symbol = symbol
    table.num_symbols = lambda: 3
    section = Section(sh_info=1, sh_type='SHT_RELA', sh_link=2)
    records = [dict(r_offset=p, r_info_type=k, r_info_sym=i, r_addend=0)
               for p,k,i in [(0,26,1),(0,51,0),(4,27,1),(12,18,2),(12,51,0)]]
    section.iter_relocations = lambda: iter(records)
    monkeypatch.setattr(link, '_elf', lambda image: SimpleNamespace(
        iter_sections=lambda: [section], get_section=lambda index: table))
    # Function at 0x1000, guard at 0x11e18, PLT at 0x1100, slot at 0x2100.
    before = pack('<5I', 0x7b7, 0x7b783, 0x13, 0x97, 0x80e7)
    after = pack('<5I', 0x127b7, 0xe187b783, 0x13, 0x97, 0x0f4080e7)
    monkeypatch.setattr(link, '_stub', lambda image, pc, n:
        pack('<4I',0x1e17,0xe3e03,0xe0367,0x13) if pc == 0x1100 else b'')
    monkeypatch.setattr(link, '_binding', lambda image, slot, k, name:
        (slot,k,name) in [(0x11e18,4,guard.name),(0x2100,5,fail.name)])
    obj = SimpleNamespace(symbol=lambda n:(0,20,1,2), code=lambda n:before)
    exe = SimpleNamespace(machine=243,type=3,symbol=lambda n:(0x11e18 if n==guard.name else 0x1000,20,1,2))
    def check(raw=after, start=8, end=12):
        exe.code = lambda n:raw
        return link.rv_object(obj,exe,'checked',dict(start=0x1000+start,end=0x1000+end))
    assert check() and not check(start=0)
    assert not check(start=9) and not check(end=9)
    for i in range(len(after)):
        assert not check(after[:i]+bytes([after[i]^1])+after[i+1:])
    for key in ('r_offset','r_info_type','r_info_sym','r_addend'):
        records[0][key] += 1
        assert not check()
        records[0][key] -= 1
