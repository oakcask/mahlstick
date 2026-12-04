import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest


CONTAINER = Path(__file__).resolve().parents[1] / "container"
sys.path.insert(0, str(CONTAINER))
spec = importlib.util.spec_from_file_location("mahl_login", CONTAINER / "login.py")
login = importlib.util.module_from_spec(spec)
spec.loader.exec_module(login)
sys.path.remove(str(CONTAINER))


class CredentialCopyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source.json"
        self.destination = self.root / "auth.json"

    def test_private_atomic_copy_replaces_destination_symlink(self):
        self.source.write_text('{"accounts": {"test": {}}}')
        unrelated = self.root / "unrelated"
        unrelated.write_text("unchanged")
        self.destination.symlink_to(unrelated)
        login.copy_private(self.source, self.destination)
        self.assertFalse(self.destination.is_symlink())
        self.assertEqual(unrelated.read_text(), "unchanged")
        self.assertEqual(self.source.read_bytes(), self.destination.read_bytes())
        self.assertEqual(stat.S_IMODE(self.destination.stat().st_mode), 0o600)
        self.assertEqual(list(self.root.glob(".login-*")), [])

    def test_source_symlink_is_rejected(self):
        unrelated = self.root / "unrelated"
        unrelated.write_text("not credentials")
        self.source.symlink_to(unrelated)
        with self.assertRaises(OSError):
            login.copy_private(self.source, self.destination)
        self.assertFalse(self.destination.exists())

    def test_missing_source_does_not_remove_existing_credentials(self):
        self.destination.write_text("existing")
        login.copy_private(self.source, self.destination)
        self.assertEqual(self.destination.read_text(), "existing")

    def test_nonregular_source_is_rejected_without_blocking(self):
        os.mkfifo(self.source)
        with self.assertRaises(ValueError):
            login.copy_private(self.source, self.destination)
        self.assertFalse(self.destination.exists())
