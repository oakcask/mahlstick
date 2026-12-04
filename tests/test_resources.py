"""The runtime must reject missing/ignored cgroup limits before starting children."""

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "mahl_resource_supervisor", Path(__file__).resolve().parents[1] / "container" / "supervisor.py"
)
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)


class ResourceVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.expected = {
            "MAHL_EXPECT_MEMORY": str(8 * 1024**3),
            "MAHL_EXPECT_CPU_QUOTA": "400000",
            "MAHL_EXPECT_PIDS": "512",
        }
        self.values = {
            "memory.max": str(8 * 1024**3), "memory.swap.max": "0",
            "cpu.max": "400000 100000", "pids.max": "512",
        }
        for name, value in self.values.items():
            (self.root / name).write_text(value + "\n")

    def verify(self):
        with patch.dict(os.environ, self.expected, clear=True):
            supervisor.verify_resource_limits(self.root)

    def test_requested_limits_are_accepted(self):
        self.verify()

    def test_stricter_limits_and_equivalent_cpu_period_are_accepted(self):
        for name, value in {"memory.max": "1048576", "cpu.max": "100000 50000", "pids.max": "64"}.items():
            (self.root / name).write_text(value)
        self.verify()

    def test_unlimited_excessive_or_malformed_limits_are_rejected(self):
        invalid = {
            "memory.max": ("max", str(9 * 1024**3), "0", "bad"),
            "memory.swap.max": ("max", "1", "-1"),
            "cpu.max": ("max 100000", "500000 100000", "400000 0", "-1 100000", "400000", "bad"),
            "pids.max": ("max", "513", "0", "-1"),
        }
        for name, values in invalid.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    (self.root / name).write_text(value)
                    with self.assertRaisesRegex(RuntimeError, "not enforced"):
                        self.verify()
                    (self.root / name).write_text(self.values[name])

    def test_missing_cgroup_files_are_rejected(self):
        for name, value in self.values.items():
            with self.subTest(name=name):
                (self.root / name).unlink()
                with self.assertRaisesRegex(RuntimeError, "not enforced"):
                    self.verify()
                (self.root / name).write_text(value)

    def test_partial_or_malformed_expectations_are_rejected(self):
        for name in self.expected:
            with self.subTest(name=name):
                expected = dict(self.expected)
                del expected[name]
                with patch.dict(os.environ, expected, clear=True):
                    with self.assertRaises(RuntimeError):
                        supervisor.verify_resource_limits(self.root)
        self.expected["MAHL_EXPECT_MEMORY"] = "bad"
        with self.assertRaises(RuntimeError):
            self.verify()

    def test_standalone_image_does_not_claim_wrapper_limits(self):
        with patch.dict(os.environ, {}, clear=True):
            supervisor.verify_resource_limits(self.root / "not-mounted")

    def test_supervisor_verifies_before_launching_children(self):
        with patch.object(supervisor, "verify_resource_limits", side_effect=RuntimeError("not enforced")):
            with patch.object(supervisor.subprocess, "Popen") as popen:
                with self.assertRaises(RuntimeError):
                    supervisor.Supervisor()
                popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
