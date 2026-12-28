"""Validate or build an isolated set of pinned trace backends."""
import argparse
from pathlib import Path
from riscv2x86_py import l3_qemu_backend as base, l3_control_backend as control
from riscv2x86_py import l3_atomic_backend as atomic, l3_lrsc_backend as lrsc
from riscv2x86_py.l3_trace_support import digest


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--control-only',action='store_true')
    p.add_argument('--validate-only', action='store_true',
                   help='Require existing backend manifests and never prepare missing ones')
    args=p.parse_args()
    parent=args.base.resolve(strict=True)
    validated=base.validate_backend(parent)
    print('Validated base',validated['backendIdentity'],flush=True)
    root=args.output.resolve()
    if not args.validate_only:
        root.mkdir(parents=True,exist_ok=True)
    for name,module in [('control',control),('atomic',atomic),('lrsc',lrsc)]:
        backend=root/name/'backend.json'
        if args.validate_only and not backend.is_file():
            raise FileNotFoundError(backend)
        if not backend.exists():
            print('Preparing',name,flush=True)
            module.prepare(parent,backend.parent)
        record=module.validate(backend)
        prefix='base' if name=='control' else 'control'
        if (Path(record[prefix+'BackendPath']).resolve()!=parent or
                record[prefix+'BackendDigest']!=digest(parent)):
            raise ValueError('Mismatched parent '+name)
        print('Validated',name,record['backendIdentity'],flush=True)
        if name=='control':
            parent=backend
            if args.control_only:break


if __name__=='__main__':
    main()
