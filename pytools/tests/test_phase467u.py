import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest, tempfile
from unittest.mock import patch

path = Path(__file__).resolve().parents[2]/'experiment/phase467u.py'
spec = importlib.util.spec_from_file_location('phase467u', path)
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)


class Archive(unittest.TestCase):
  def test_snapshot(self):
    td = tempfile.TemporaryDirectory()
    self.addCleanup(td.cleanup)
    tmp_path = Path(td.name)
    src = tmp_path/'original'
    src.mkdir()
    (src/'sources.json').write_text('{"hashes":{}}')
    for n in ('a','b'):
        (src/n).write_text('original')
    (src/'ref').symlink_to(src/'a')
    mock = patch.object(u, 'select', lambda a: [src])
    mock.start()
    self.addCleanup(mock.stop)
    mock = patch.object(u.shutil, 'disk_usage', lambda p: SimpleNamespace(free=10**12))
    mock.start()
    self.addCleanup(mock.stop)
    dest = tmp_path/'snapshot'
    u.snapshot(SimpleNamespace(r=src, action='create', dest=dest))
    pin = u.digest(dest/'manifest.json')
    src.rename(tmp_path/'hidden')
    root = dest/'tree'/src.relative_to('/')
    assert (root/'ref').read_text() == 'original'
    assert (root/'a').samefile(root/'b')
    u.verify(dest, pin)
    (root/'a').write_text('changed')
    with self.assertRaises(ValueError):
        u.verify(dest, pin)


  def test_escape(self):
    td = tempfile.TemporaryDirectory()
    self.addCleanup(td.cleanup)
    tmp_path = Path(td.name)
    (tmp_path/'external').symlink_to(tmp_path.parent)
    with self.assertRaises(ValueError):
        u.inventory(tmp_path)
