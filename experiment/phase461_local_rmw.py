"""Fresh public batch, followed by bounded local-object functional comparisons."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

from phase454_l3 import CORPUS, check, read, rows, run
from riscv2x86_py.approved_replacement import approved_replacement
from riscv2x86_py.l3_atomic_spec import spec
from riscv2x86_py.l3_trace_support import digest, require_json_match
from riscv2x86_py.local_rmw_probe import harness, audit
from riscv2x86_py import l3_discovery

CASES = {'case_055': ('exchange',32,'relaxed'), 'case_058': ('exchange',32,'acq_rel'),
         'case_127': ('fetch_add',32,'relaxed'), 'case_134': ('fetch_add',64,'acq_rel'),
         'case_331': ('fetch_add',64,'relaxed')}


def execute(root, label, command):
    (root/(label+'.json')).write_text(json.dumps(command))
    with (root/(label+'.out')).open('wb') as out, (root/(label+'.err')).open('wb') as err:
        subprocess.run(command, cwd=root, check=True, timeout=90, stdout=out, stderr=err)
    return (root/(label+'.out')).read_text()


def compare(root, req, args, key):
    from riscv2x86_py.automatic_batch_cli import inspect_entry_points
    source = Path(req['sourcePath'])
    check(req['sourceDigest']==digest(source),'Source identity mismatch')
    require_json_match(l3_discovery.produce(req),read(root/'transcript.json')['response'],'Discovery changed')
    item, = req['candidates']
    finding = item['finding']
    functions = item['compilerFunctions']
    _, fresh = inspect_entry_points(source, clang=args.clang, translation_only=True)
    fid = finding['fragment']['compilerFragmentAuthority']['functionIdentity']
    def select(fs):
        fn, = [x for x in fs if x['functionId']==fid]
        return {k:fn[k] for k in ('compilerLocalRmwScope','compilerMemoryCallSignature','l2OperandBoundary')}
    require_json_match(select(functions),select(fresh),'Compiler replay changed')
    sequence = bool(finding['approvalArtifact'].get('l2LrscProofFacts'))
    probe = spec(finding, functions, _sequence=sequence, _local_probe=True)
    op = probe['operation']
    check((op['rmw_operation'],op['width_bits'],op['success_ordering'])==CASES[key], 'Operation mismatch')

    raw = source.read_bytes()
    start,end = finding['rewriteBeginOffset'],finding['rewriteEndOffset']
    check(0<=start<end<=len(raw) and raw[start:end].decode()==finding['rawSourceText'],'Source extent')
    target = raw[:start]+approved_replacement(finding).encode()+raw[end:]
    (root/'source.c').write_bytes(raw)
    (root/'target.c').write_bytes(target)
    (root/'driver.c').write_text(harness(probe))
    observed = []
    traces = {}
    if args.trace_backends:
        from riscv2x86_py.l3_local_observation import capture
        manifest = args.trace_backends.resolve()/('lrsc' if sequence else 'atomic')/'backend.json'
        check(manifest.is_file(),str(manifest))


    (root/'probe.json').write_text(json.dumps(probe,indent=2))
    for side,cc,flags,runner in (
            ('source',args.cross,['-march=rv64gc','-mabi=lp64d','-static'],[args.qemu]),
            ('target',args.native,[],[])):
        execute(root,side+'-build',[cc,'-std=gnu11','-O2',*(['-no-pie'] if args.trace_backends else []),'-DRV2X86_NO_MAIN',*flags,
                                   side+'.c','driver.c','-o',side])
        # Preserve actual compiled function bytes for subsequent trace attribution.
        disassembler = args.cross_objdump if side=='source' else args.native_objdump
        listing = execute(root,side+'-disassembly',[disassembler,'-w','-d',side])
        marker = '<'+probe['name']+'>:'
        check(listing.count(marker)==1, 'Expected one compiled function: '+side)
        section = listing.split(marker,1)[1].split('\n\n',1)[0]
        (root/(side+'-region.txt')).write_text(marker+section+'\n')
        (root/(side+'-disassembly.out')).unlink()
        stdout = execute(root,side+'-run',runner+['./'+side])
        observed.append(stdout)
        count = audit(probe,stdout)
        if args.trace_backends:
            traces[side] = capture(root,side,probe,listing,manifest)
            print(key,side,traces[side],flush=True)
    check(observed[0]==observed[1],'Differential mismatch')
    return dict(traces=traces,observationsPerSide=count,probeIdentity=probe['probeIdentity'],sequence=sequence,
                source=digest(root/'source.c'),target=digest(root/'target.c'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frontend',required=True,type=Path)
    parser.add_argument('--clang',default='/usr/bin/clang-10')
    parser.add_argument('--cross',default='riscv64-linux-gnu-gcc')
    parser.add_argument('--native',default='gcc')
    parser.add_argument('--cross-objdump',default='riscv64-linux-gnu-objdump')
    parser.add_argument('--native-objdump',default='objdump')
    parser.add_argument('--qemu',default='qemu-riscv64')
    parser.add_argument('--trace-backends',type=Path)
    parser.add_argument('--jobs',type=int,default=1)
    args = parser.parse_args()
    archive = Path('experiment/corpus/rv64-semantic-corpus-400.zip')
    check(hashlib.sha256(archive.read_bytes()).hexdigest()==CORPUS,'Corpus digest')
    with zipfile.ZipFile(archive) as z:
        names = [n for n in z.namelist() if Path(n).suffix=='.c' and Path(n).stem in CASES]
        inputs = {Path(n).stem:z.read(n) for n in names}
    check(len(names)==len(inputs)==len(CASES),'Missing or duplicate inputs')
    base = Path('experiment/results').resolve()
    base.mkdir(exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='phase461-local-',dir=base))
    print('OUT='+str(out),flush=True)
    batch = rows(run(out,set(inputs),inputs,args))
    records = {}
    for path in out.rglob('*.l3-intent-production.json'):
        doc = read(path)
        source = Path((doc.get('request') or {}).get('sourcePath',''))
        if source.parent==out/'input':
            records.setdefault(source.stem,[]).append(doc)
    summary = dict(scope='bounded local machine observations' if args.trace_backends else 'bounded functional differential only',claimsL3=False,matched={},errors={})
    for key in sorted(inputs):
        root = out/key
        root.mkdir()
        try:
            check(all(batch[key]['programValidationLevels'][l]=='verified' for l in ('L0','L1','L2')),
                  'Baseline incomplete')
            doc, = records[key]
            req = doc['request']
            source = Path(req['sourcePath'])
            check(source==out/'input'/(key+'.c') and source.read_bytes()==inputs[key],'Input mismatch')
            (root/'transcript.json').write_text(json.dumps(doc))
            summary['matched'][key] = compare(root,req,args,key)
            print(key,summary['matched'][key],flush=True)
        except Exception as exc:
            import traceback
            traceback.print_exc()
            summary['errors'][key] = type(exc).__name__+': '+str(exc)
    (out/'summary.json').write_text(json.dumps(summary,indent=2))
    print(json.dumps(summary,indent=2))
    check(not summary['errors'] and len(summary['matched'])==len(inputs),'Local comparison incomplete')


if __name__=='__main__':
    main()
