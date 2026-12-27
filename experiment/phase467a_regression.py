"""Run Phase467-A checks. Restore a trusted SYSTEM profile only in the child."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "pytools/tests"


def restore_path(saved, current):
    changed = sorted(k for k in set(saved) | set(current) if saved.get(k) != current.get(k))
    if changed:
        print("Search environment differences:", changed, flush=True)
    if set(changed) - {"PATH"}:
        raise ValueError("Other compiler inputs changed: reprobe required")
    old, new = saved["PATH"].split(":"), current["PATH"].split(":")
    if old != new:
        if set(old) != set(new) or not all(os.path.isabs(x) for x in old):
            raise ValueError("PATH membership or relative paths changed: reprobe required")
        same = list(dict.fromkeys(old)) == list(dict.fromkeys(new))
        print("Restoring PATH:", "duplicate entries" if same else "directory order", flush=True)
    return saved["PATH"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=["focused", "system", "full", "interface"])
    group = parser.parse_args().group
    local = str(ROOT / "pytools")
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(filter(None, [local, os.getenv("PYTHONPATH")])))
    if group in ("system", "full"):
        sys.path.insert(0, local)
        from riscv2x86_py.system_build_profile import compiler_environment
        path = Path(env["RV2X86_CONTROLLED_SYSTEM_BACKEND"]).resolve(strict=True)
        if path.is_dir():
            path = path / "backend.json"
        saved = json.loads(path.read_text())["buildProfile"]["searchEnvironment"]
        env["PATH"] = restore_path(saved, compiler_environment())
        env["RV2X86_CONTROLLED_SYSTEM_BACKEND"] = str(path)
        subprocess.run([sys.executable, "-c", """
import os, json
from pathlib import Path
from riscv2x86_py.system_build_profile import compiler_environment
from riscv2x86_py.controlled_system_backend import validate_backend
path = Path(os.environ['RV2X86_CONTROLLED_SYSTEM_BACKEND'])
if compiler_environment() != json.loads(path.read_text())['buildProfile']['searchEnvironment']:
    raise SystemExit('Environment mismatch')
print('Exact environment. Validated backend:', validate_backend(path)['backendIdentity'])
"""], cwd=ROOT, env=env, check=True)
    names = {
        "focused": ["l3_atomic_trace", "l3_fence_trace", "l3_route_prerequisites"],
        "system": ["l3_system_production"],
        "interface": ["l2_static_contract", "l2_expression_bindings", "l2_zero_operand", "static_discovery"],
    }
    files = (sorted(TESTS.glob("test_l3*.py")) if group == "full" else
             [TESTS / ("test_" + name + ".py") for name in names[group]])
    args = ["-k", "independent_audit_consumer or test_l3_route_prerequisites"] if group == "focused" else []
    return subprocess.call([sys.executable, "-m", "pytest", "-q", "-rs", "--tb=short",
                            *args, *map(str, files)], env=env, cwd=ROOT)


if __name__ == "__main__":
    sys.exit(main())
