"""Read-only inventory, immutable snapshot and offline integrity check for Q/R evidence."""
import argparse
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
    dest = a.dest.resolve()
    require(not any(dest.is_relative_to(p.resolve()) for p in roots), 'nested destination')
    require(shutil.disk_usage(dest.parent).free > total + 6*2**30, 'need logical size plus 6 GiB free')
    dest.mkdir(mode=0o700)
    tree = dest/'tree'
    def local(p):
        return tree/p.relative_to('/')
    for p in paths:
        if p not in links and p.is_dir():
            local(p).mkdir(parents=True, exist_ok=True)
    copies = {}
    for p in files:
        d = local(p)
        d.parent.mkdir(parents=True, exist_ok=True)
        key = (digest(p), p.stat().st_mode & 0o777)
        if key in copies:
            os.link(copies[key], d)
        else:
            shutil.copyfile(p, d)
            d.chmod(key[1])
            require(digest(d) == key[0], p)
            copies[key] = d
    for p,t in links.items():
        d = local(p)
        d.parent.mkdir(parents=True, exist_ok=True)
        d.symlink_to(os.path.relpath(local(t), d.parent))
    require(select(a) == roots, 'source changed')
    entries = inventory(tree)
    for p in files:
        require(entries[str(p.relative_to('/'))][1] == digest(p), p)
    mf = dest/'manifest.json'
    mf.write_text(json.dumps(dict(entries=entries, formalReplay=False), sort_keys=True))
    print('MANIFEST', digest(mf), 'unique files', len(copies))
    verify(dest, digest(mf))


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    sub = cli.add_subparsers(dest='action', required=True)
    for action in ['scan','create','verify']:
        parser = sub.add_parser(action)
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
