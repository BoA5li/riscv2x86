"""Pinned corpus triage. No L3 execution, evidence approval or policy changes."""
import argparse
import ast
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import zipfile

ZIP = Path(__file__).resolve().parent / 'corpus/rv64-semantic-corpus-400.zip'
PIN = 'aa59955f0174441849537ad3c8613c4728549a57c045c3016cb457ddaf41cb4e'
MEM = 'memory.fragment-access'
CTRL = 'control.fragment-events'
SYNC = 'synchronization.fragment-events'
SCALAR = set(('add addi addiw addw addi16sp addi4spn mv mul mulw mulh mulhu mulhsu '
              'div divu divw divuw rem remu remw remuw xor xori and andi or ori not neg '
              'slt sltu slti sltiu sll slli sllw slliw srl srli srlw srliw sra srai sraw '
              'sraiw sub subw nop li lui').split())


def require(ok, why):
    if not ok:
        raise ValueError(why)


def classify(ops, goto=False):
    props, flags = ({CTRL} if goto else set()), set()
    for op in ops:
        k = op.removeprefix('c.')
        if k in 'lb lbu lh lhu lw lwu ld sb sh sw sd lwsp ldsp swsp sdsp'.split():
            props.add(MEM)
        elif k in 'beq bne blt bge bltu bgeu beqz bnez jal jalr j jr'.split():
            props.add(CTRL)
        elif re.fullmatch(r'(amo(add|swap|and|or|xor|minu?|maxu?)|lr|sc)\.[wd](\.(aq|rl|aqrl))?', k):
            props.update((MEM, SYNC))
        elif k in ('fence', 'fence.i'):
            props.add(SYNC)
            flags.add(k)
        elif k in ('ecall', 'wfi'):
            flags.add('controlled-system')
        elif k.startswith('csr'):
            flags.add('csr-review')
        elif k not in SCALAR:
            flags.add('unknown:' + op)
    return sorted(props), sorted(flags)


def scan(data, program):
    # Only for this pinned generator: one statement per single-line probe.
    rows = {}
    probes = {p['function']: p for p in program['probes']}
    seen = set()
    for n, line in enumerate(data.decode().splitlines(), 1):
        if '__asm__' not in line:
            continue
        fn = re.search(r'\bprobe_\d+(?=\()', line)[0]
        require(fn not in seen, 'duplicate probe')
        seen.add(fn)
        matches = list(re.finditer(r'__asm__\s*(volatile|goto)?\s*\("([^"]*)"\s*(?::|\)\s*;)', line))
        matches = [m for m in matches if not re.search(r"\bregister\s+[^;{}]*$", line[:m.start()])]
        require(len(matches) == 1, line)
        m = matches[0]
        text = ast.literal_eval('"' + m[2] + '"')
        ops = []
        for inst in re.split('[;\n]', text):
            inst = re.sub(r'^\s*\w+:', '', inst).strip()
            if inst:
                ops.append(inst.split()[0])
        props, flags = classify(ops, m[1] == 'goto')
        loc = f'{n}:{len(line[:m.start()].encode()) + 1}'
        rows[loc] = dict(function=fn, suite=program['suite'], ops=ops,
                         manifestOps=probes[fn]['instructions'], context=line,
                         hints=props, flags=flags, location=loc)
    require(seen == set(probes) and len(seen) == len(program['probes']), 'probe inventory')
    return rows


def corpus():
    require(sha256(ZIP.read_bytes()).hexdigest() == PIN, 'unexpected corpus')
    root = 'rv64-semantic-corpus-400/'
    cases = {}
    with zipfile.ZipFile(ZIP) as z:
        for p in json.loads(z.read(root+'manifest.json'))['programs']:
            data = z.read(root+p['file'])
            key = Path(p['file']).stem
            require(sha256(data).hexdigest() == p['sha256'], key)
            cases[key] = data, scan(data, p)
    require(set(cases) == {f'case_{i:03}' for i in range(1,401)}
            and sum(len(v[1]) for v in cases.values()) == 603, 'corpus membership')
    return cases


def reconcile(rows, reqs, src):
    prefix = str(src) + ':'
    found = {}
    for r in reqs:
        fid = r['fragmentId']
        loc = fid.removeprefix(prefix)
        require(fid.startswith(prefix) and loc not in found, 'foreign or duplicate fragment')
        found[loc] = r
    for loc, row in rows.items():
        r = found.get(loc)
        ids = {p['propertyId'] for p in r['requiredProperties']} if r else set()
        row.update(eligibility=r['eligibilityStatus'] if r else 'missing',
                   declared=sorted(ids), missingHints=sorted(set(row['hints'])-ids),
                   extraDeclarations=sorted(ids-set(row['hints'])))
    return sorted(found.keys()-rows.keys())


def audit(d, folder, key, item, data, rows, backends, rec):
    case = folder/'batch/cases'/key
    req = d.read(case/'evaluation-request.json')
    src = (Path(req['sourceRoot'])/req['sourceRelativePath']).resolve(strict=True)
    require(src == folder.parent/'input'/(key+'.c') and src.read_bytes() == data, 'source mismatch')
    path = folder/'batch'/item['resultPath']
    require(path.resolve() == case/'evaluation-result.json', 'foreign result')
    result = d.read(path)
    levels = item.get('programValidationLevels') or {}
    rec.update(status=item['status'], levels=levels, reasons=item.get('reasonCodes', []))
    link = result.get('translationEvaluationLink') or {}
    raw = link.get('l3Requirements')
    reqs = d.parse_l3_requirement_manifest(raw).requirements if raw is not None else []
    rec['extraLocations'] = reconcile(rows, reqs, src)
    require(item['status'] == result['status'], 'status mismatch')
    if item['status'] != 'verified' or any(levels.get(k) != 'verified' for k in ('L0','L1','L2')):
        rec.update(stage='prerequisite', firstUnverified=next(
            (k for k in ('L0','L1','L2') if levels.get(k) != 'verified'), 'program'))
        return
    if rec['extraLocations'] or any(r['eligibility']=='missing' for r in rows.values()):
        rec.update(stage='inventory_gap')
        return
    try:
        members, routes = d.inspect(folder, item, src, False)
    except ValueError as exc:
        rec.update(stage='inspection_blocked', detail=str(exc))
        plan = getattr(exc, 'plan', None) or {}
        rec['inspectionReasons'] = sorted({reason for member in plan.get('members', [])
                                           for reason in member.get('reasonCodes', [])})
        return
    require(set(routes) == {k for k,v in members.items() if v[0]=='eligible'}, 'route coverage')
    for loc, route in routes.items():
        rows[loc]['route'] = route
    catalog = {**d.LOCAL, **d.REGIONS, 'joint':'joint'}
    plan = dict(status='discovered', routes=routes)
    d.schedule({key:plan}, set(catalog))
    rec['plan'] = plan
    rec['stage'] = {'blocked':'profile_blocked', 'not_applicable':'no_local_demand',
                    'planned':'route_candidate'}[plan['status']]
    if routes:
        rec['backendFiles'] = {k: ('not_supplied' if not backends else
            'present_unvalidated' if (backends/catalog[k]/'backend.json').is_file()
            else 'missing') for k in sorted(set(routes.values()))}


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False)+'\n')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--discover', action='store_true', help='run public discovery including L0-L2')
    mode.add_argument('--replay', type=Path, help='prior F4F discovery directory')
    p.add_argument('--frontend', type=Path)
    p.add_argument('--backends', type=Path)
    p.add_argument('--jobs', type=int, default=1)
    p.add_argument('--timeout-seconds', type=int, default=600)
    args = p.parse_args()
    require(args.jobs > 0 and args.timeout_seconds > 0, 'invalid limits')
    cases = corpus()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    flat = [dict(case=k, **row) for k, (_, rows) in cases.items() for row in rows.values()]
    with (out/'source.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(flat[0]))
        w.writeheader()
        w.writerows(flat)
    summary = dict(corpusSha256=PIN, programs=len(cases), probes=len(flat),
                   fragmentHints=Counter(x for r in flat for x in r['hints']),
                   programHints=Counter(x for _,rs in cases.values()
                                        for x in {p for r in rs.values() for p in r['hints']}),
                   flags=Counter(x for r in flat for x in r['flags']),
                   programsWithHints=sum(any(r['hints'] for r in rs.values()) for _,rs in cases.values()),
                   opcodeDifferences=sum(r['ops']!=r['manifestOps'] for r in flat),
                   mode='source', l3ExecutionRequested=False, semanticApproval=False)
    save(out/'source.json', summary)
    print(json.dumps(summary), flush=True)
    if not (args.discover or args.replay):
        return 0
    from riscv2x86_py import l3_local_dispatch as d
    if args.discover:
        require(args.frontend and args.frontend.is_file(), 'frontend required')
        args.frontend = args.frontend.resolve()
        args.input = out/'input'
        args.input.mkdir()
        args.plan_only = True
        for k,(data,_) in cases.items():
            (args.input/(k+'.c')).write_bytes(data)
        folder = out/'discovery'
        batch, items = d.batch(args, folder, frozenset(args.input.glob('*.c')))
    else:
        folder = args.replay.resolve(strict=True)
        batch = d.read(folder/'batch/batch-evaluation.json')
        items = {r['caseId']:r for r in batch['cases']}
    require(set(items)==set(cases) and len(batch['cases'])==batch['caseCount']==400, 'batch membership')
    records = {}
    for key,(data,rows) in cases.items():
        rec = records[key] = dict(fragments=rows)
        try:
            audit(d, folder, key, items[key], data, rows, args.backends, rec)
        except Exception as exc:
            rec.update(stage='audit_error', detail=repr(exc))
    stages = Counter(r['stage'] for r in records.values())
    fragments = [r for _,rs in cases.values() for r in rs.values()]
    summary.update(mode='replay' if args.replay else 'discovery', batchIdentity=batch['batchIdentity'],
                   inspectionReasons=Counter(code for rec in records.values()
                                             for code in rec.get('inspectionReasons', [])),
                   stages=stages, eligibility=Counter(r.get('eligibility','unread') for r in fragments),
                   routes=Counter(r['route'] for r in fragments if 'route' in r),
                   missingHints=Counter(x for rec in records.values()
                       if rec['stage'] in ('route_candidate','profile_blocked','no_local_demand')
                       for r in rec['fragments'].values() for x in r['missingHints']),
                   unresolvedHints=Counter(x for rec in records.values()
                       if rec['stage'] not in ('route_candidate','profile_blocked','no_local_demand')
                       for r in rec['fragments'].values() for x in r['hints']),
                   blockers=Counter(reason for rec in records.values() for reason in rec.get('reasons',[])),
                   firstUnverified=Counter(rec['firstUnverified'] for rec in records.values()
                                           if 'firstUnverified' in rec),
                   extraDeclarations=Counter(x for r in fragments for x in r.get('extraDeclarations',[])),
                   backendFiles=Counter(x for r in records.values() for x in r.get('backendFiles',{}).values()))
    save(out/'cases.json', records)
    save(out/'summary.json', summary)
    print(json.dumps(summary))
    return 2 if stages['audit_error'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
