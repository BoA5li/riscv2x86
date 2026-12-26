"""Read-only: replay original discovery and print projected regions for observer design."""
import json
from pathlib import Path
import argparse
from phase454_l3 import read, check, rows, demands
from phase458_routes import discovery, digest, inspect, FAMILIES


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pilot',type=Path)
    args = parser.parse_args()
    root = args.pilot.resolve()
    batch = read(root/'batch/batch-evaluation.json')
    summary = read(root/'audit.json')
    check(batch['batchIdentity']==summary['defaultBatch'],'Wrong discovery batch')
    cases = rows(batch)
    seen = set()
    for path in sorted(root.rglob('*.l3-intent-production.json')):
        if path.relative_to(root).parts[0]=='configured':
            continue
        doc = read(path)
        req = doc.get('request') or {}
        source = Path(req.get('sourcePath',''))
        if source.parent!=root/'input' or source.stem not in summary['requiresExecution']:
            continue
        key = source.stem
        check(key not in seen and digest(source)==req['sourceDigest'],'Input or duplicate: '+key)
        seen.add(key)
        check(discovery.produce(req)==doc['response'],'Discovery drift: '+key)
        regions = []
        for item in req['candidates']:
            f = item['finding']
            ob = discovery.analyze(f,item['compilerFunctions'])
            if ob.get('logicalProjection') is None:
                continue
            fn, = [x for x in item['compilerFunctions'] if x['functionId']==
                   f['fragment']['compilerFragmentAuthority']['functionIdentity']]
            regions.append(dict(fragment=f['fragment']['id'],statement=f['rawSourceText'],
                                projection=ob['logicalProjection'],properties=ob['requiredProperties'],
                                signature=fn.get('compilerMemoryCallSignature'),
                                scopeKeys=sorted(k for k in fn if 'Scope' in k or 'Region' in k)))
        if regions:
            expected = {r['fragmentId']:r for r in demands(root,cases[key])}
            print(json.dumps(dict(case=key,regions=regions,route=inspect(req,expected,FAMILIES)),
                             indent=2))
    check(seen==set(summary['requiresExecution']),'Incomplete input inventory')
    print('Read-only review complete. No execution claimed.')


if __name__=='__main__':
    main()
