"""Real renamed input -> compiler -> proof -> kernel/native -> central audit.

No simulated source executable is accepted in these production tests.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import pytest


@pytest.mark.parametrize('operation',['ecall','wfi'])
@pytest.mark.parametrize('corpus', [False, True], ids=['void', 'original'])
def test_real_controlled_m_system_renamed_production(tmp_path,operation,corpus):
    backend=os.environ.get('RV2X86_CONTROLLED_SYSTEM_BACKEND','')
    frontend=os.environ.get('RISCV2X86_TEST_FRONTEND','')
    clang=os.environ.get('RV2X86_SYSTEM_CLANG','') or shutil.which('clang')
    if not backend:
        pytest.skip('explicit controlled M-mode backend not selected')
    assert Path(backend).is_file(),'selected M-mode backend manifest missing'
    assert frontend and Path(frontend).is_file(),'selected M-mode production frontend missing'
    assert clang and Path(clang).is_file(),'selected M-mode AST compiler missing'
    root=Path(__file__).resolve().parents[2]
    inputs=tmp_path/'inputs';inputs.mkdir()
    source=inputs/'unrelated_name.c'
    source.write_text('void independently_renamed(void) { __asm__ volatile("'+operation+'" ::: "memory"); }\n')
    if corpus:
        from hashlib import sha256
        from zipfile import ZipFile
        name, expected = {
            'ecall': ('case_148.c','c6520751906efa2b51d709c33b4b450af50771cc5989da58fa05355ce4e981bc'),
            'wfi': ('case_149.c','7bc6590198accff0bbba57b92cba2112de144a29c2816f08b9e86c300cf5d43c')
        }[operation]
        with ZipFile(root/'experiment/corpus/rv64-semantic-corpus-400.zip') as archive:
            data = archive.read('rv64-semantic-corpus-400/seeds/'+name)
        assert sha256(data).hexdigest() == expected
        source.unlink()
        source = inputs/name
        source.write_bytes(data)
    output=tmp_path/'production'
    result=subprocess.run([sys.executable,str(root/'experiment/run_controlled_system_routes.py'),
        '--source',str(source),'--frontend',frontend,'--clang',clang,'--backend',backend,
        '--output',str(output)],capture_output=True,text=True,timeout=2400,check=False)
    logs={str(p.relative_to(output)):p.read_text(errors='replace')[-12000:]
          for p in output.rglob('*.log')}
    assert result.returncode==0,result.stdout+result.stderr+json.dumps(logs)
    status=json.loads((output/'run-status.json').read_text())
    assert status['productionAcceptanceComplete'] is True
    assert status['originalLinuxUserEquivalent'] is False
    assert status['L3Equivalent'] is False
    assert status['completedRoutes']==[operation]
    assert status['productionAcceptance'][0]['programValidationLevels']=={
        'L0':'verified','L1':'verified','L2':'verified','L3':'not_run'}

    audit = status['productionAcceptance'][0]['layerAudit']
    assert audit['interfaceChecks']['required'] == audit['interfaceChecks']['verified'] == 1
    assert audit['functionalEvidence'] != audit['interfaceEvidence']
