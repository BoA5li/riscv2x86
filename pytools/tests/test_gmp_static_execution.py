"""Exercise actual archive replacement and relink with a native fixture."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest

from riscv2x86_py import native_captured_deployment as d
from riscv2x86_py.native_dependency_evidence import archive_members
from .test_native_captured_deployment import captured  # noqa: F401

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[2] / 'experiment'), *sys.path]):
    from execute_gmp_static import archive_layout, rebuild


def test_rebuild_replaces_one_archive_member_preserving_original(captured):
    root, build, plan = captured
    ar, ranlib = shutil.which('ar'), shutil.which('ranlib')
    if not ar or not ranlib:
        pytest.skip('GNU archive tools required')
    archive = build / 'libprobe.a'
    subprocess.run([ar, 'rcs', str(archive), str(build / 'original.o'), str(build / 'target.o')],
                   check=True)
    archive_ref = d.snapshot(archive)
    members = archive_members(archive.read_bytes())
    member = members[0]
    action = plan['originalObjectProducer']
    pin = {'name': member['name'], 'digest': member['digest'], 'offset': member['headerOffset']}
    side = {'machine': 62, 'archive': archive_ref, 'refs': [archive_ref],
            'archiveTools': {'archive': d.snapshot(ar), 'ranlib': d.snapshot(ranlib)},
            'layout': archive_layout(members), 'link': plan['entry'],
            'positions': plan['entryLibraryPositions'], 'env': {'PATH': os.environ['PATH'], 'LC_ALL': 'C'},
            'producers': [(member, action)]}
    source = build / 'replacement.i'
    source.write_text('int value(void) { return 9; }\n')
    result = rebuild(side, pin, action['actionIdentity'], source, ['value'], root / 'isolated', 30)
    assert d.snapshot(archive) == archive_ref
    new_layout = archive_layout(archive_members(Path(result['archive']['path']).read_bytes()))
    assert new_layout[1:] == side['layout'][1:]
    assert new_layout[0] == ('original.o', result['object']['digest'])
    assert result['attributedFunctions'] == ['value']
    assert subprocess.run([result['executable']['path']], check=False).returncode == 9
    with pytest.raises(ValueError, match='MEMBER_BINDING_NOT_UNIQUE'):
        rebuild(side, dict(pin, offset=0), action['actionIdentity'], source, ['value'], root / 'bad', 30)
