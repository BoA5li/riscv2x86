"""Read-only inventory, immutable snapshot and offline integrity check for Q/R evidence."""
import argparse
import re
import hashlib
import json
import os
import shutil
from pathlib import Path


def require(ok, msg):
    if not ok:
        raise ValueError(str(msg))


def digest(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda: f.read(1048576), b''):
            h.update(b)
    return h.hexdigest()


def read(p):
    return json.loads(p.read_bytes())


def inventory(root):
    out = {}
    def visit(p):
        name = str(p.relative_to(root))
        if p.is_symlink():
            target = p.resolve(strict=True)
            require(target.is_relative_to(root), p)
            out[name] = ['link', os.path.relpath(target, p.parent)]
        elif p.is_dir():
            out[name] = ['dir']
            for child in sorted(p.iterdir()):
                visit(child)
        else:
            require(p.is_file(), p)
            s = p.stat()
            out[name] = ['file', digest(p), s.st_size, s.st_mode & 0o777]
    for p in sorted(root.iterdir()):
        visit(p)
    return out


def verify(dest, pin):
    mf = dest/'manifest.json'
    require(digest(mf) == pin, 'manifest digest')
    tree = dest/'tree'
    require(not tree.is_symlink(), tree)
    require(inventory(tree) == read(mf)['entries'], 'snapshot drift')
    print('INTEGRITY PASS (formal replay still required)')


def select(a):
    q, m, r = a.q, a.m, a.r
    src = read(r/'sources.json')
    plan = read(q/'plan.json')
    report = read(r/'summary.json')
    audit = read(q/'audit.json')
    require(audit == read(q/'run.json') and not audit['pending']
            and not audit['blockedGroups'], 'campaign incomplete')
    require(src['pins'] == plan['pins'] == audit['pins']
            and report['commit'] == plan['pins']['head'], 'pins')
    require(len(src['hashes']) >= 9, 'missing provenance')
    for path, h in src['hashes'].items():
        require(digest(Path(path)) == h, path)
    front = Path(read(m/'summary.json')['frontend'])
    require(digest(front) == plan['pins']['frontend'], front)
    require(digest(a.corpus) == report['corpus'], 'corpus')
    require(len(read(m/'fresh/cases.json')) == sum(report['programs'].values()), 'membership')
    read(a.s/'summary.json')
    roots = [m, r, a.s, a.k, front, a.corpus, a.p4/'retest.json', q/'lock']
    roots += [q/n for n in ('plan.json','run.json','audit.json')]
    for base in (q, a.p4):
        roots.append(base/'backends')
        for backend in (base/'backends').iterdir():
            roots.append(backend.resolve(strict=True))
    for name, h in plan['pins']['backends'].items():
        require(digest(q/'backends'/name/'backend.json') == h, name)
    def accepted(folder):
        receipt = folder/'accepted.json'
        data = read(receipt)
        attempt = (folder/data['attempt']).resolve(strict=True)
        require(attempt.parent == folder and read(attempt/'result/summary.json')['allPassed'] is True, folder)
        roots.extend([receipt, attempt])
        return digest(receipt), digest(attempt/'invocation.json')
    expected = {f"{i:03d}-{g['name']}" for i,g in enumerate(plan['groups'])}
    require(expected == set(src['receipts']), 'receipt set')
    for name, row in src['receipts'].items():
        require(accepted(q/name) == (row['receipt'], row['invocation']), name)
    p4, = a.p4.glob('*-local-atomic')
    accepted(p4)
    print('Q batches', len(expected), 'fresh', report['fresh'], 'replayed', report['replayed'])
    print('frontend', front)
    for root in roots:
        require(root.exists() and root.is_absolute(), root)
    return roots


def snapshot(a):
    roots = select(a)
    extra = getattr(a, 'include', [])
    for item in extra:
        require(item.is_relative_to(a.q.parents[1]) and item != a.q.parents[1], item)
        print('EXTRA', item)
    roots = roots + extra
    paths = set()
    def collect(p):
        if p in paths:
            return
        paths.add(p)
        if p.is_dir() and not p.is_symlink():
            for child in p.iterdir():
                collect(child)
    for p in roots:
        collect(p)
    for p in read(a.r/'sources.json')['hashes']:
        require(Path(p) in paths, 'wrong input root '+p)
    links = {p:p.resolve(strict=True) for p in paths if p.is_symlink()}
    for p,t in links.items():
        require(t in paths, f'outside selection: {p} -> {t}')
    files = sorted(p for p in paths if p not in links and not p.is_dir())
    total = sum(p.stat().st_size for p in files)
    print('files', len(files), 'links', len(links), 'logical GiB', round(total/2**30, 3))
    if a.action == 'scan':
        return
    require(not os.path.lexists(a.dest), 'destination exists')
    dest = a.dest.resolve()
    require(not os.path.lexists(dest.with_name(dest.name+'.partial')), 'partial snapshot exists')
    require(not any(dest.is_relative_to(p.resolve()) for p in roots), 'nested destination')
    fs = os.statvfs(dest.parent)
    block = fs.f_frsize or 4096
    sizes, keys, refs = {}, {}, {}
    def inspect(x, field=''):
        if isinstance(x, dict):
            for k,v in x.items():
                inspect(k, '<key>')
                inspect(v, k)
        elif isinstance(x, list):
            for v in x:
                inspect(v, field)
        elif isinstance(x, str) and '/experiment/results/' in x:
            for hit in re.finditer(r'/[^\s"\x00]*?/experiment/results/([^/\s"]+)[^\s"]*', x):
                target = Path(re.sub(r':\d+(?::\d+)?$', '', hit.group()))
                if target not in paths and '.c:' in str(target):
                    source = Path(str(target).split('.c:', 1)[0]+'.c')
                    if source in paths:
                        continue
                if target in paths:
                    continue
                pair = (hit[1], field[:90])
                if pair not in refs:
                    refs[pair] = [0, str(p), str(target)[:350]]
                refs[pair][0] += 1
    for i,p in enumerate(files, 1):
        if i % 10000 == 0:
            print('HASH', i, len(files), flush=True)
        key = (digest(p), p.stat().st_mode & 0o777)
        keys[p] = key
        sizes[key] = p.stat().st_size
        if p.suffix == '.json':
            inspect(read(p))
    for pair, row in sorted(refs.items()):
        print('REVIEW', *pair, *row)
    payload = sum(((s+block-1)//block)*block for s in sizes.values())
    metadata = (len(paths)-len(files)+len(sizes))*block + sum(
        len(json.dumps(str(p)))+256 for p in paths) + 128*2**20
    gib = getattr(a, 'reserve_gib', 6)
    require(gib >= 1, 'reserve must be positive')
    reserve = gib*2**30
    free = shutil.disk_usage(dest.parent).free
    print('unique', len(sizes), 'payload GiB', round(payload/2**30,3),
          'overhead estimate GiB', round(metadata/2**30,3),
          'required incl reserve GiB', round((payload+metadata+reserve)/2**30,3),
          'free GiB', round(free/2**30,3))
    require(not dest.exists(), 'destination exists')
    require(free >= payload+metadata+reserve, 'insufficient space, no snapshot started')
    if a.action == 'plan':
        print('SPACE PLAN PASS')
        return
    final = dest
    dest = final.with_name(final.name+'.partial')
    dest.mkdir(mode=0o700)
    print('STAGING', dest)
    tree = dest/'tree'
    def local(p):
        return tree/p.relative_to('/')
    for p in paths:
        if p not in links and p.is_dir():
            local(p).mkdir(parents=True, exist_ok=True)
    copies = {}
    for i,p in enumerate(files, 1):
        if i % 10000 == 0:
            print('COPY', i, len(files), flush=True)
        d = local(p)
        d.parent.mkdir(parents=True, exist_ok=True)
        key = keys[p]
        if i % 128 == 0:
            require(shutil.disk_usage(dest).free >= reserve, 'reserve reached')
        if key in copies:
            os.link(copies[key], d)
        else:
            require(shutil.disk_usage(dest).free >= reserve+sizes[key]+block, 'reserve reached')
            shutil.copyfile(p, d)
            d.chmod(key[1])
            require(digest(d) == key[0], p)
            copies[key] = d
    for p,t in links.items():
        d = local(p)
        d.parent.mkdir(parents=True, exist_ok=True)
        d.symlink_to(os.path.relpath(local(t), d.parent))
    require(select(a) + extra == roots, 'source changed')
    entries = inventory(tree)
    for p in files:
        require(entries[str(p.relative_to('/'))][1] == digest(p), p)
    mf = dest/'manifest.json'
    require(shutil.disk_usage(dest).free >= reserve+sum(len(json.dumps(str(p)))+256 for p in paths), "manifest reserve")
    mf.write_text(json.dumps(dict(entries=entries, formalReplay=False), sort_keys=True))
    print('MANIFEST', digest(mf), 'unique files', len(copies))
    verify(dest, digest(mf))
    require(not os.path.lexists(final), 'destination appeared')
    dest.rename(final)
    print('SNAPSHOT READY', final, digest(final/'manifest.json'))


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    sub = cli.add_subparsers(dest='action', required=True)
    for action in ['scan','plan','create','verify']:
        parser = sub.add_parser(action)
        if action in ('plan','create'):
            parser.add_argument('--reserve-gib', type=int, default=6)
            parser.add_argument('--include', type=lambda s: Path(s).resolve(strict=True),
                                action='append', default=[])
        if action != 'verify':
            for name in 'm k p4 q r s corpus'.split():
                parser.add_argument('--'+name, type=lambda s: Path(s).resolve(strict=True), required=True)
        if action != 'scan':
            parser.add_argument('--dest', type=Path, required=True)
        if action == 'verify':
            parser.add_argument('--sha256', required=True)
    args = cli.parse_args()
    if args.action == 'verify':
        verify(args.dest.resolve(), args.sha256)
    else:
        snapshot(args)
