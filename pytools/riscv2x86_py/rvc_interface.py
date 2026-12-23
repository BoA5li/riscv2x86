"""Opt-in RVC inspection view. Never use the view to compile or execute a program."""
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory

from .gnu_operand_relations import derive, identity


def require(ok, reason):
    if not ok:
        raise ValueError('rvc.' + reason)


def digest(data):
    return 'sha256:' + sha256(data).hexdigest()


# Deliberately finite grammar: direct, single instruction, positional operands,
# simple C identifiers. Ignore comments and literals outside the asm statement.
_TOKEN = re.compile(rb"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\w+|\S""", re.S)
_OPERAND = rb'"[+=]?cr"\s*\(\s*[a-zA-Z_]\w*\s*\)'
_STMT = re.compile(
    rb'(?:asm|__asm__|__asm)\s*(?:volatile\s*)?(?:goto\s*)?\(\s*"(?P<asm>c\.[a-z0-9]+ [^"\\\n]+)"'
    rb'\s*:\s*(?P<out>' + _OPERAND + rb')?\s*'
    rb'(?::\s*(?P<ins>' + _OPERAND + rb'(?:\s*,\s*' + _OPERAND + rb')?)?\s*'
    rb'(?::\s*(?:"memory"|:\s*[A-Za-z_]\w*)\s*)?)?\)\s*;')
_FORMS = (
    (r'c\.(?:addw|subw|sub|and|xor|or) %0,%1', ['+cr'], ['cr']),
    (r'c\.(?:andi|srai|srli) %0,-?\d+', ['+cr'], []),
    (r'c\.l[wd] %0,\d+\(%1\)', ['=cr'], ['cr']),
    (r'c\.s[wd] %0,\d+\(%1\)', [], ['cr', 'cr']),
    (r'c\.b(?:eq|ne)z %0,%l\[[A-Za-z_]\w*\]', [], ['cr']),
)


def check_shape(asm, outputs, inputs):
    require(any(re.fullmatch(pattern, asm) and outputs == out and inputs == ins
                for pattern, out, ins in _FORMS), 'unsupported-form')


def project(data):
    view = bytearray(data)
    sites = {}
    for token in _TOKEN.finditer(data):
        if token[0] not in (b'asm', b'__asm', b'__asm__'):
            continue
        m = _STMT.match(data, token.start())
        if not m or not (m['out'] or m['ins']):
            continue
        prefix = data[data.rfind(b'\n', 0, m.start())+1:m.start()]
        require(b'#' not in prefix and b'\\\n' not in data, 'preprocessor')
        asm = m['asm'].decode()
        groups = []
        for key in ('out', 'ins'):
            group = []
            for c in re.finditer(rb'"([+=]?cr)"', m[key] or b''):
                group.append(c[1].decode())
                end = m.start(key) + c.end()
                view[end-3:end] = b'r" '
            groups.append(group)
        check_shape(asm, *groups)
        line = data.count(b'\n', 0, m.start()) + 1
        require(all(s['line'] != line for s in sites.values()), 'ambiguous-line')
        sites[m.start()] = dict(line=line, start=m.start(), end=m.end(), asm=asm,
                                outputs=groups[0], inputs=groups[1])
    return bytes(view), sites


@contextmanager
def analysis_view(source, enabled=True):
    if not enabled or os.environ.get('RISCV2X86_RVC_COMPAT') != '1':
        yield (), None
        return
    path = Path(source).resolve()
    data = path.read_bytes()
    view, sites = project(data)
    if not sites:
        yield (), None
        return
    with TemporaryDirectory() as d:
        copy = Path(d) / 'inspection.c'
        copy.write_bytes(view)
        require(';' not in str(path) + str(copy), 'remap-path')
        yield ('-Xclang', '-remap-file', '-Xclang', str(path) + ';' + str(copy)), (path, data, view, sites)
        require(path.read_bytes() == data, 'changed-source')


def check_allocations(site, rows):
    # GCC #APP expansions, including inlined copies. No fixed physical registers
    # in the accepted templates, so each positional register is a value carrier.
    pattern = re.escape(site['asm']).replace(r'\ ', r'\s+')
    pattern = re.sub(r'%l\\\[\w+\\\]', lambda _: r'\.L\w+', pattern)
    for i in range(len(site['outputs']) + len(site['inputs'])):
        pattern = pattern.replace('%' + str(i), r'(?:s[01]|a[0-5]|x(?:[89]|1[0-5]))')
    require(isinstance(rows, list) and rows and all(
        isinstance(row, str) and re.fullmatch(pattern, row) for row in rows), 'allocation')


FLAGS = ('-std=gnu11', '-O2', '-march=rv64gc', '-mabi=lp64d', '-c', '-save-temps=obj')


def allocations(path, data, sites):
    gcc = shutil.which('riscv64-linux-gnu-gcc')
    require(gcc, 'source-compiler-missing')
    flags = list(FLAGS)
    with TemporaryDirectory() as d:
        obj = Path(d) / 'probe.o'
        result = subprocess.run([gcc, *flags, str(path), '-o', str(obj)],
                                capture_output=True, timeout=90)
        require(not result.returncode, 'original-build: ' + result.stderr.decode(errors='replace')[:500])
        require(path.read_bytes() == data, 'changed-source')
        assembly = obj.with_suffix('.s').read_text()
        common = dict(compiler=digest(Path(gcc).read_bytes()), flags=flags,
                      sourceDigest=digest(data), objectDigest=digest(obj.read_bytes()))
    evidence = {}
    for start, site in sites.items():
        rows = re.findall(r'^#\s*' + str(site['line']) + r' "' + re.escape(str(path))
                          + r'" 1\n[ \t]*([^\n]+)\n# 0 "" 2', assembly, re.M)
        check_allocations(site, rows)
        evidence[start] = dict(common, site=site, expansions=rows)
    return evidence


def restore(raw, state, snapshot):
    path, data, view, sites = state
    require(snapshot == data, 'snapshot')
    report = json.loads(raw.read_text())
    evidence = allocations(path, data, sites)
    raw.with_name('rvc-inspection.json').write_bytes(raw.read_bytes())
    for finding in report['findings']:
        start = finding.get('rewriteBeginOffset')
        if start not in sites:
            continue
        site = sites[start]
        end = finding['rewriteEndOffset']
        frag = finding['fragment']
        require(start in evidence and end == site['end'] and frag['rawAsmText'] == site['asm']
                and Path(frag['fileName']).resolve() == path and frag['astBeginOffset'] == start
                and finding['rawSourceText'].encode() == view[start:end], 'frontend-range')
        for role in ('outputs', 'inputs'):
            require([op['constraint'] for op in frag[role]] ==
                    [c.replace('cr', 'r') for c in site[role]], 'frontend-constraints')
            for op, constraint in zip(frag[role], site[role]):
                op['constraint'] = constraint
        finding['rawSourceText'] = data[start:end].decode()
        finding['rvcInspection'] = dict(evidence.pop(start), viewDigest=digest(view))
    require(not evidence, 'unmatched-site')
    raw.write_text(json.dumps(report))


def restricted(fragment):
    return any((o['constraint'] if isinstance(o, dict) else o.constraint).lstrip('=+&%') == 'cr'
               for o in [*fragment.outputs, *fragment.inputs])


def source_relation(fragment):
    return derive([o['constraint'] for o in fragment['outputs']],
                  [o['constraint'] for o in fragment['inputs']], retain_register_class=True)


def mapping(fragment, contract, approval, replacement):
    """Replay class erasure only for value carriers in an approved GNU lowering.

    The ISA proof owns the operation. This proof checks that no source register
    identity escapes the template and that every carrier survives serialization.
    """
    from .phase6f_renderer import GnuAsmNode, GnuAsmOperand, _serialize_asm
    auth = fragment['compilerFragmentAuthority']
    relation = validate_inspection(fragment, auth)
    evidence = auth['rvcInspection']
    asm = fragment['rawAsmText']
    require(auth['authorityIdentity'] == contract['authority'], 'authority')
    goto = bool(fragment.get('gotoLabels'))
    require(approval['proofStatus'] == 'approved' and approval['shellSemanticsPreserved'] is True
            and approval['architectureSemanticsPreserved'] is True
            and approval['sourceFragmentId'] == fragment['id']
            and approval['replacementKind'] == ('gnu_asm_goto' if goto else 'gnu_inline_asm')
            and contract['complete'] is True and set(fragment['clobbers']) <= {'memory'}
            and goto == ('%l[' in asm), 'approval')
    rows = relation['operands']
    operands = fragment['outputs'] + fragment['inputs']
    source = {r['index']: r for r in contract['source']}
    target = {r['index']: r for r in contract['target']}
    order = contract['gnuOutputs'] + contract['gnuInputs']
    n = len(rows)
    require(len(source) == len(contract['source']) == len(target) == len(contract['target']) == n
            and sorted(contract['gnuOutputs']) == list(range(len(fragment['outputs'])))
            and sorted(order) == list(range(n)), 'operand-coverage')
    rendered = {}
    for i, row in enumerate(rows):
        op, src, dst = operands[i], source[i], target[i]
        typ = op['compilerType']
        require(row['allowedRegisters'] == list(range(8, 16))
                and not op.get('compilerFixedRegister') and not op.get('isTied')
                and not op.get('isEarlyClobber') and typ['sideEffectFree'] is True
                and (typ['isInteger'] or typ['isPointer']) and typ['widthBits'] == src['width']
                and dst['width'] in (None, src['width']) and src['expression'] == op['exprText']
                and src['access'] == row['access'] == dst['access']
                and src['tie'] is dst['tie'] is None and src['early'] is False
                and dst['classes'] == ['general_register'] and dst['gnu'] in ('', 'r'),
                'carrier')
        prefix = {'input': '', 'output': '=', 'read_write': '+'}[dst['access']]
        require(prefix or not dst['early'], 'early-input')
        rendered[i] = GnuAsmOperand(prefix + ('&' if dst['early'] else '') + 'r', src['expression'])
    if any('semanticAccess' in row for row in source.values()):
        require(asm.startswith(('c.lw ', 'c.ld ', 'c.sw ', 'c.sd '))
                and operands[1]['compilerType']['isPointer'] is True
                and source[1].get('semanticAccess') == 'address', 'address')
    template = contract['rvcTemplate']
    refs = re.findall(r'%[bwhkq]?(\d+)', template)
    require(sorted(set(map(int, refs))) == list(range(n))
            and '%%' not in template and not re.search(r'%[0-9]+\$', template), 'template')
    clobbers = (('cc',) if contract['preserveCc'] else ()) + (('memory',) if contract['preserveMemory'] else ())
    node = GnuAsmNode(template, contract['preserveVolatile'],
                      tuple(rendered[i] for i in contract['gnuOutputs']),
                      tuple(rendered[i] for i in contract['gnuInputs']), clobbers,
                      tuple(label for label, _ in contract['labels']))
    require(_serialize_asm(node, is_goto=goto) == replacement, 'rendered-binding')
    return dict(schemaVersion='riscv2x86.rvc-carrier-mapping.v1',
                relation=relation, inspectionIdentity=identity(evidence),
                authority=auth['authorityIdentity'], plan=approval['planId'],
                constraints=approval['constraintsId'], target=contract['target'],
                operandOrder=order, replacementDigest=digest(replacement.encode()))


def validate_inspection(fragment, auth):
    relation = source_relation(fragment)
    evidence = auth.get('rvcInspection')
    require(relation.get('registerMappingProofRequired') and evidence, 'inspection-required')
    site = evidence['site']
    asm = fragment['rawAsmText']
    check_shape(asm, relation['outputs'], relation['inputs'])
    require(site == dict(start=fragment['astBeginOffset'], end=fragment['endOffset'],
                         line=fragment['line'], asm=asm, outputs=relation['outputs'],
                         inputs=relation['inputs']) and auth['fragmentId'] == fragment['id']
            and evidence['sourceDigest'] == auth['sourceDigest']
            and auth['targetTriple'] == 'riscv64-linux-gnu', 'source-mismatch')
    for key in ('compiler', 'sourceDigest', 'viewDigest', 'objectDigest'):
        require(re.fullmatch(r'sha256:[a-f0-9]{64}', evidence[key]), 'evidence-digest')
    require(evidence['flags'] == list(FLAGS), 'source-flags')
    check_allocations(site, evidence['expansions'])
    return relation


def check_slice(fragment, source_text):
    auth = fragment.get('compilerFragmentAuthority') or {}
    if not ('rvcInspection' in auth or any(o['constraint'].lstrip('=+&%') == 'cr'
            for o in fragment['outputs'] + fragment['inputs'])):
        return
    validate_inspection(fragment, auth)
    _, sites = project(source_text.encode())
    expected = dict(auth['rvcInspection']['site'])
    expected.update(start=0, end=expected['end'] - expected['start'], line=1)
    require(sites == {0: expected}, 'original-slice')
