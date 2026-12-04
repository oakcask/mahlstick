"""The context helper owns input selection; fingerprinting hashes its output."""

import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest


HELPER = Path(__file__).resolve().parents[1] / "bin" / "mahl-build-context"


class BuildContextTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source with spaces"
        self.source.mkdir()
        (self.source / "Dockerfile").write_text("FROM scratch\nCOPY container /app\n")
        (self.source / "container").mkdir()
        self.script = self.source / "container" / "main.py"
        self.script.write_text("print('hello')\n")
        self.script.chmod(0o644)

    def run_helper(self, setup_script=None, **env):
        return subprocess.run(
            ["bash", str(HELPER), str(self.source)]
            + ([] if setup_script is None else [str(setup_script)]),
            capture_output=True, env=dict(os.environ, **env), timeout=10,
        )

    def archive(self, **env):
        result = self.run_helper(**env)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout

    def test_selects_only_build_inputs_including_nested_assets(self):
        package = self.source / "container" / "providers" / "github"
        package.mkdir(parents=True)
        for name in ("__init__.py", "defaults.toml", "template.json", "file with\nnewline"):
            (package / name).write_text(name)
        (self.source / "README.md").write_text("not a build input")
        (self.source / "host-secret").write_text("not a build input")
        for parent in (self.source / "container", package):
            cache = parent / "__pycache__"
            cache.mkdir()
            (cache / "main.pyc").write_bytes(b"cache")
            (cache / "other.json").write_text("also excluded")
            (parent / "main.pyc").write_bytes(b"cache")
            (parent / "main.pyo").write_bytes(b"cache")
        with tarfile.open(fileobj=io.BytesIO(self.archive())) as archive:
            self.assertEqual(set(archive.getnames()), {
                "Dockerfile", "container", "container/main.py",
                "container/providers", "container/providers/github",
                *("container/providers/github/" + name for name in
                  ("__init__.py", "defaults.toml", "template.json", "file with\nnewline")),
            })
            self.assertEqual(archive.extractfile("container/main.py").read(), self.script.read_bytes())

    def test_normalizes_time_ownership_order_and_installation_path(self):
        package = self.source / "container" / "providers"
        package.mkdir()
        for name in ("z.json", "a.py", "m.toml"):
            (package / name).write_text(name)
        expected = self.archive()
        for path in (self.source, *self.source.rglob("*")):
            os.utime(path, (1234567890, 1234567890))
        moved = self.root / "moved installation"
        self.source.rename(moved)
        self.source = moved
        # Recreate siblings in the opposite insertion order.
        for name in ("a.py", "m.toml", "z.json"):
            path = moved / "container" / "providers" / name
            data = path.read_bytes()
            path.unlink()
            path.write_bytes(data)
        self.assertEqual(self.archive(), expected)
        with tarfile.open(fileobj=io.BytesIO(expected)) as archive:
            for member in archive:
                self.assertEqual(member.mtime, 0)
                self.assertEqual((member.uid, member.gid), (0, 0))
                self.assertEqual((member.uname, member.gname), ("", ""))

    def test_permission_and_symlink_target_changes_are_detected(self):
        original = self.archive()
        self.script.chmod(0o755)
        self.assertNotEqual(self.archive(), original)
        link = self.source / "container" / "current"
        link.symlink_to("main.py")
        original = self.archive()
        link.unlink()
        link.symlink_to("other.py")
        self.assertNotEqual(self.archive(), original)

    def test_does_not_follow_symlinks_outside_the_context(self):
        outside = self.root / "outside"
        outside.mkdir()
        secret = outside / "secret"
        secret.write_text("do not include")
        (self.source / "container" / "external").symlink_to(outside, target_is_directory=True)
        original = self.archive()
        secret.write_text("changed outside")
        self.assertEqual(self.archive(), original)
        with tarfile.open(fileobj=io.BytesIO(original)) as archive:
            member = archive.getmember("container/external")
            self.assertTrue(member.issym())
            self.assertEqual(member.linkname, str(outside))
            self.assertNotIn("container/external/secret", archive.getnames())

    def test_hardlink_identity_is_not_a_build_input(self):
        linked = self.source / "container" / "copy.py"
        os.link(self.script, linked)
        original = self.archive()
        linked.unlink()
        shutil.copy2(self.script, linked)
        self.assertEqual(self.archive(), original)

    def test_host_tar_options_do_not_change_the_context(self):
        self.assertEqual(self.archive(TAR_OPTIONS="--exclude=*.py"), self.archive())

    def test_setup_script_is_snapshotted_without_sibling_files(self):
        script = self.root / "my setup.sh"
        script.write_text("set -eu\napt-get update\n")
        (self.root / "host-secret").write_text("not a build input")
        result = self.run_helper(script)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
            self.assertEqual(set(archive.getnames()), {
                "Dockerfile", "container", "container/main.py", "mahl-setup.sh",
            })
            self.assertEqual(archive.extractfile("mahl-setup.sh").read(), script.read_bytes())
            dockerfile = archive.extractfile("Dockerfile").read().decode()
            self.assertTrue(dockerfile.endswith(
                "USER root\nCOPY mahl-setup.sh /opt/mahl-setup.sh\n"
                "RUN /bin/sh /opt/mahl-setup.sh\nUSER 1000:1000\n"))
        self.assertNotIn("mahl-setup", (self.source / "Dockerfile").read_text())
        self.assertEqual(len(list(self.source.iterdir())), 2)

    def test_setup_content_not_location_time_or_mode_changes_fingerprint(self):
        script = self.root / "setup.sh"
        script.write_text("echo first\n")
        original = self.run_helper(script).stdout
        script.chmod(0o755)
        os.utime(script, (123, 123))
        moved = self.root / "moved setup.sh"
        script.rename(moved)
        self.assertEqual(self.run_helper(moved).stdout, original)
        moved.write_text("echo second\n")
        self.assertNotEqual(self.run_helper(moved).stdout, original)

    def test_explicit_setup_symlink_snapshots_file_content(self):
        script = self.root / "setup.sh"
        script.write_text("echo setup\n")
        link = self.root / "alias.sh"
        link.symlink_to(script)
        self.assertEqual(self.run_helper(link).stdout, self.run_helper(script).stdout)

    def test_invalid_setup_paths_fail_without_archive(self):
        for script in ("", self.root / "missing.sh", self.root):
            with self.subTest(script=script):
                result = self.run_helper(script)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"MAHL_SETUP_SCRIPT", result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_custom_snapshot_honors_tar_exclusions_and_cleans_temporary_files(self):
        script = self.root / "setup.sh"
        script.write_text("echo setup\n")
        temp = self.root / "temporary"
        temp.mkdir()
        cache = self.source / "container" / "__pycache__"
        cache.mkdir()
        (cache / "cached.pyc").write_bytes(b"cache")
        result = self.run_helper(script, TMPDIR=str(temp), TAR_OPTIONS="--exclude=*.py")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
            self.assertIn("container/main.py", archive.getnames())
            self.assertNotIn("container/__pycache__", archive.getnames())
        self.assertEqual(list(temp.iterdir()), [])
        (self.source / "Dockerfile").unlink()
        result = self.run_helper(script, TMPDIR=str(temp))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list(temp.iterdir()), [])

    def test_missing_inputs_fail_instead_of_producing_a_valid_fingerprint(self):
        for name in ("Dockerfile", "container"):
            with self.subTest(name=name):
                path = self.source / name
                moved = self.root / name
                path.rename(moved)
                result = self.run_helper()
                self.assertNotEqual(result.returncode, 0)
                moved.rename(path)


if __name__ == "__main__":
    unittest.main()
