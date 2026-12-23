"""Audit the unmodified Phase439 inventory before running the unified batch."""
import argparse
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from riscv2x86_py.automatic_batch_cli import _sysroot
from riscv2x86_py.automatic_translation_command import compiler_authority_report, translation_functions
from riscv2x86_py.frontend_report_admission import validate_frontend_report
from riscv2x86_py.rvc_interface import analysis_view, restore, require, check_allocations
from riscv2x86_py.schema import _frag_from
from riscv2x86_py.assemble import materialize_template
from riscv2x86_py.l2_static_contract import _compiler_bindings


def inspect(frontend, path, record, directory):
    snapshot = path.read_bytes()
    require(sha256(snapshot).hexdigest() == record['sha256'], 'source-digest')
    flags = ['--target=riscv64-linux-gnu', '--sysroot=' + _sysroot(),
             '-std=gnu11', '-march=rv64gc', '-mabi=lp64d']
    raw = directory / 'raw_report.json'
    with analysis_view(path) as (extra, state):
        require(state is not None, 'set-RISCV2X86_RVC_COMPAT=1')
        subprocess.run([str(frontend), '--analysis-only', '-o', str(directory/'dummy'),
                        '--src-root', str(path.parent), '--report-json', str(raw),
                        str(path), '--', *flags, *extra], check=True, stdout=subprocess.DEVNULL)
    validate_frontend_report(raw, require_current=True)
    restore(raw, state, snapshot)
    functions = translation_functions(path, flags)
    report, joins = compiler_authority_report(json.loads(raw.read_text()), path, functions)
    (directory/'joined.json').write_text(json.dumps(report))
    require(snapshot == path.read_bytes(), 'changed-source')
    sites = []
    for finding in report['findings']:
        if 'rvcInspection' not in finding:
            continue
        frag = _frag_from(finding['fragment'])
        _compiler_bindings(asdict(frag), finding['sourceDigest'])
        asm = materialize_template(frag).normalized_asm
        site = finding['rvcInspection']['site']
        check_allocations(site, [asm.splitlines()[0]])
        subprocess.run(['riscv64-linux-gnu-as', '-march=rv64gc', '-mabi=lp64d',
                        '-o', str(directory / (str(site['start'])+'.o'))],
                       input=asm+'\n', text=True, check=True)
        sites.append(dict(line=site['line'], function=frag.enclosingFunction,
                          instruction=site['asm'].split()[0],
                          constraints=site['outputs'] + site['inputs']))
    require(sites == record['sites'], 'inventory-mismatch')
    return len(sites)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ('input', 'frontend', 'out'):
        p.add_argument('--'+arg, type=Path, required=True)
    args = p.parse_args()
    inventory = json.loads(Path(__file__).with_name('phase439_inventory.json').read_text())
    args.out.mkdir(parents=True, exist_ok=False)
    errors = {}
    total = 0
    for record in inventory['records']:
        name = record['case']
        directory = args.out / name
        directory.mkdir()
        try:
            total += inspect(args.frontend.resolve(), (args.input / (name+'.c')).resolve(),
                             record, directory)
        except Exception as exc:
            errors[name] = repr(exc)
    result = dict(scope='source admission, compiler join and materialization only',
                  cases=len(inventory['records']), sites=total, errors=errors)
    print(json.dumps(result, indent=2))
    (args.out/'summary.json').write_text(json.dumps(result, indent=2))
    return int(bool(errors) or total != inventory['sites'])


if __name__ == '__main__':
    raise SystemExit(main())
