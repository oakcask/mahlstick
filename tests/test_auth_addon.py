import base64
import importlib.util
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

CONTAINER = Path(__file__).resolve().parents[1] / "container"
sys.path.insert(0, str(CONTAINER))
from mahl_auth.config import make_plan
from mahl_auth.engine import AuthEngine
sys.path.remove(str(CONTAINER))

try:
    from mitmproxy import connection, http
except ImportError:
    connection = http = None


@unittest.skipIf(http is None, "Requires the proxy image's mitmproxy dependency")
class AuthAddonTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location(
            "mahl_auth_addon", CONTAINER / "auth_addon.py"
        )
        module = importlib.util.module_from_spec(spec)
        with patch.dict(os.environ, {}, clear=True):
            spec.loader.exec_module(module)
        self.module = module
        with patch.dict(os.environ, {"GH_TOKEN": "synthetic-test-token"}, clear=True):
            self.addon = module.from_environment()

    def flow(self, url, upstream=None):
        request = http.Request.make("GET", url)
        flow = http.HTTPFlow(
            connection.Client(peername=("127.0.0.1", 1), sockname=("127.0.0.1", 8080)),
            connection.Server(address=upstream or (request.host, request.port)),
        )
        flow.request = request
        return flow

    def test_api_overwrites_placeholder_and_forged_host(self):
        flow = self.flow("https://api.github.com/user")
        flow.request.headers["Authorization"] = "Bearer placeholder"
        flow.request.host_header = "untrusted.invalid"
        self.addon.requestheaders(flow)
        self.assertEqual(flow.request.headers["Authorization"], "Bearer synthetic-test-token")
        self.assertEqual(flow.request.host_header, "api.github.com")

    def test_git_uses_basic_auth(self):
        for suffix in ("info/refs?service=git-upload-pack", "git-upload-pack", "git-receive-pack"):
            flow = self.flow("https://github.com/owner/repo.git/" + suffix)
            self.addon.requestheaders(flow)
            auth = flow.request.headers["Authorization"]
            self.assertTrue(auth.startswith("Basic "))
            self.assertEqual(base64.b64decode(auth[6:]), b"x-access-token:synthetic-test-token")

    def test_no_token_for_other_hosts_paths_plaintext_or_ports(self):
        for url in (
            "https://example.com/user", "https://api.github.com.attacker.invalid/user",
            "https://github.com/owner/repo", "http://api.github.com/user",
            "https://api.github.com:8443/user", "https://github.com/login",
        ):
            with self.subTest(url=url):
                flow = self.flow(url)
                self.addon.requestheaders(flow)
                self.assertNotIn("Authorization", flow.request.headers)

    def test_cross_host_redirect_does_not_get_credentials(self):
        first = self.flow("https://api.github.com/repos/owner/repo/actions/runs/1/logs")
        self.addon.requestheaders(first)
        second = self.flow("https://logs.example.com/signed-download")
        self.addon.requestheaders(second)
        self.assertNotIn("Authorization", second.request.headers)

    def test_mismatched_upstream_is_rejected_before_injection(self):
        flow = self.flow("https://api.github.com/user", ("untrusted.invalid", 443))
        self.addon.requestheaders(flow)
        self.assertEqual(flow.response.status_code, 400)
        self.assertNotIn("Authorization", flow.request.headers)

    def test_gitlab_custom_header_and_forged_host(self):
        plan = make_plan({"auth": {"lab": {"provider": "gitlab"}}})
        addon = self.module.AuthAddon(AuthEngine(plan, {"GITLAB_TOKEN": "lab-secret"}))
        flow = self.flow("https://gitlab.com/api/v4/user")
        flow.request.host_header = "untrusted.invalid"
        flow.request.headers["PRIVATE-TOKEN"] = "placeholder"
        flow.request.headers["Authorization"] = "Bearer placeholder"
        addon.requestheaders(flow)
        self.assertEqual(flow.request.host_header, "gitlab.com")
        self.assertEqual(flow.request.headers["PRIVATE-TOKEN"], "lab-secret")
        self.assertNotIn("Authorization", flow.request.headers)

    def test_provider_failure_rejects_without_reflecting_secret(self):
        class BrokenEngine:
            def authenticate(self, *args):
                raise RuntimeError("exception containing synthetic-test-token")
        flow = self.flow("https://api.github.com/user")
        self.module.AuthAddon(BrokenEngine()).requestheaders(flow)
        self.assertEqual(flow.response.status_code, 502)
        self.assertNotIn(b"synthetic-test-token", flow.response.content)
        self.assertNotIn("Authorization", flow.request.headers)

    def test_addon_consumes_secret_environment_and_signals_readiness(self):
        import tempfile
        with tempfile.TemporaryDirectory() as root:
            ready = Path(root) / "ready"
            with patch.dict(os.environ, {"GH_TOKEN": "synthetic-test-token",
                                         "MAHL_AUTH_READY": str(ready)}, clear=True):
                addon = self.module.from_environment()
                self.assertNotIn("GH_TOKEN", os.environ)
                self.assertFalse(ready.exists())
                addon.running()
                self.assertTrue(ready.is_file())

    def test_app_lifecycle_rotates_credentials_and_expired_token_returns_502(self):
        from test_github_app import CONFIG
        from mahl_auth.github_app import TokenUnavailable
        from unittest.mock import Mock
        plan = make_plan({"auth": {"app": CONFIG}})
        runtime = Mock()
        runtime.credentials.return_value = {"token": "initial-token"}
        with patch.object(plan.instances[0].provider, "runtime", return_value=runtime):
            engine = AuthEngine(plan, {})
        addon = self.module.AuthAddon(engine)
        addon.running()
        runtime.start.assert_called_once()
        for token in ("initial-token", "replacement-token"):
            runtime.credentials.return_value = {"token": token}
            flow = self.flow("https://api.github.com/repos/owner/repo/actions/runs")
            addon.requestheaders(flow)
            self.assertEqual(flow.request.headers["Authorization"], "Bearer " + token)
        runtime.credentials.side_effect = TokenUnavailable("private-key-detail")
        flow = self.flow("https://api.github.com/repos/owner/repo/actions/runs")
        addon.requestheaders(flow)
        self.assertEqual(flow.response.status_code, 502)
        self.assertNotIn(b"private-key", flow.response.content)
        self.assertNotIn("Authorization", flow.request.headers)
        addon.done()
        runtime.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
