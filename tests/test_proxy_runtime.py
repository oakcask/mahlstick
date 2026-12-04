"""Startup publishes only public client data and keeps secrets out of relays."""

import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


CONTAINER = Path(__file__).resolve().parents[1] / "container"
sys.path.insert(0, str(CONTAINER))
spec = importlib.util.spec_from_file_location("auth_proxy_runtime", CONTAINER / "proxy.py")
proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proxy)
sys.path.remove(str(CONTAINER))


class ProxyRuntimeTests(unittest.TestCase):
    def test_tracebacks_require_synthetic_credentials(self):
        for mode, token, traceback_expected in (("0", "private-token", False),
                                                 ("1", "private-token", False),
                                                 ("1", "mahl-diagnostic", True)):
            with self.subTest(mode=mode, token=token):
                output = io.StringIO()
                with patch.dict(os.environ, {"GH_TOKEN": token, "MAHL_PROXY_DIAGNOSTICS": mode}, clear=True), \
                        patch.object(proxy, "main", side_effect=RuntimeError("startup detail")) as main, \
                        patch.object(proxy.sys, "stderr", output):
                    self.assertEqual(proxy.run(), 1)
                self.assertEqual("Traceback" in output.getvalue(), traceback_expected)
                self.assertNotIn("private-token", output.getvalue())
                if mode == "1" and token == "private-token":
                    main.assert_not_called()
                else:
                    main.assert_called_once_with(diagnostics=traceback_expected)

    def test_only_mitmdump_inherits_secrets_and_ready_requires_addon(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            shared = root / "shared"
            shared.mkdir()
            confdir = root / "mitmproxy"
            config = root / "plan.json"
            config.write_text(json.dumps({"auth": {"lab": {"provider": "gitlab", "token_env": "LAB_TOKEN"}}}))
            supervisor = Mock()
            # First check is startup; second ends the final supervision loop.
            supervisor.check.side_effect = [None, RuntimeError("test shutdown")]
            captures = []

            def start(command, **kwargs):
                captures.append((command, kwargs, dict(os.environ)))
                if Path(command[1]).name == "auth_proxy.py":
                    (confdir / "mitmproxy-ca-cert.pem").write_text("public CA")
                    Path(kwargs["env"]["MAHL_AUTH_READY"]).touch()

            supervisor.start.side_effect = start
            with patch.dict(os.environ, {"LAB_TOKEN": "synthetic-lab-token", "MAHL_AUTH_PLAN": str(config)}, clear=True), \
                    patch.object(proxy, "Supervisor", return_value=supervisor), \
                    patch.object(proxy.socket, "create_connection"), \
                    patch.object(Path, "is_socket", return_value=True):
                with self.assertRaisesRegex(RuntimeError, "test shutdown"):
                    proxy.main(shared, confdir)
                self.assertNotIn("LAB_TOKEN", os.environ)
            self.assertEqual(len(captures), 2)
            self.assertEqual(captures[0][1]["env"]["LAB_TOKEN"], "synthetic-lab-token")
            self.assertNotIn("env", captures[1][1])
            self.assertNotIn("LAB_TOKEN", captures[1][2])
            public = (shared / "client.json").read_text()
            self.assertNotIn("synthetic-lab-token", public)
            self.assertNotIn("LAB_TOKEN", json.loads(public)["env"])
            self.assertEqual(json.loads(public)["env"]["GITLAB_TOKEN"], "glpat-mahl_placeholder")
            self.assertTrue((shared / "ready").is_file())
            self.assertEqual((shared / "startup-stage").read_text(), "client-config\n")
            supervisor.close.assert_called_once()

    def test_no_ready_without_successful_addon_initialization(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            shared = root / "shared"
            shared.mkdir()
            confdir = root / "mitmproxy"
            supervisor = Mock()
            # A CA and listening socket alone must not be enough to publish ready.
            supervisor.start.side_effect = lambda *args, **kwargs: (confdir / "mitmproxy-ca-cert.pem").touch()
            with patch.dict(os.environ, {"GH_TOKEN": "synthetic-test-token"}, clear=True), \
                    patch.object(proxy, "Supervisor", return_value=supervisor), \
                    patch.object(proxy.socket, "create_connection"), \
                    patch.object(proxy.time, "monotonic", side_effect=[0, 21]):
                with self.assertRaisesRegex(RuntimeError, "Proxy startup timed out"):
                    proxy.main(shared, confdir)
            self.assertFalse((shared / "ready").exists())
            self.assertEqual((shared / "startup-stage").read_text(), "mitmdump\n")
            self.assertEqual(supervisor.start.call_count, 1)
            supervisor.close.assert_called_once()

    def test_resource_check_failure_publishes_stage_without_exception_details(self):
        with tempfile.TemporaryDirectory() as root:
            shared = Path(root)
            with patch.object(proxy, "Supervisor", side_effect=RuntimeError("private details")):
                with self.assertRaises(RuntimeError):
                    proxy.main(shared, shared / "mitmproxy")
            self.assertEqual((shared / "startup-stage").read_text(), "resource-limits\n")
            self.assertFalse((shared / "ready").exists())


if __name__ == "__main__":
    unittest.main()
