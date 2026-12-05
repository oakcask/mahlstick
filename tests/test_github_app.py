"""Installation credentials rotate independently of requests and stay proxy-local."""

import base64
import copy
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

CONTAINER = Path(__file__).resolve().parents[1] / "container"
sys.path.insert(0, str(CONTAINER))
from mahl_auth.config import make_plan
from mahl_auth.engine import AuthEngine
from mahl_auth.github_app import InstallationToken, NoRedirect, TokenUnavailable
from mahl_auth.model import ConfigError, RequestView
sys.path.remove(str(CONTAINER))

CONFIG = {
    "provider": "github-app", "client_id": "Iv1.example", "installation_id": 123,
    "private_key_file": "app.pem", "repository_ids": [456],
    "permissions": {"contents": "write", "pull_requests": "write", "actions": "write"},
}


class TokenTests(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.wall = 1700000000
        self.fetch = Mock(side_effect=self.result)
        self.manager = self.make_manager()
        self.addCleanup(self.manager.close)

    def result(self):
        return {"token": "synthetic-token", "expires_at": datetime.fromtimestamp(
            self.wall + 3600, timezone.utc).isoformat(), "repositories": [{"id": 456}],
            "permissions": {**CONFIG["permissions"], "metadata": "read"}}

    def make_manager(self, **options):
        return InstallationToken({**CONFIG, **options}, fetch=self.fetch,
                                 clock=lambda: self.now, wall=lambda: self.wall)

    def advance(self, seconds):
        self.now += seconds
        self.wall += seconds

    def test_rotates_token_before_expiry_and_ignores_early_refresh(self):
        self.manager.refresh()
        self.assertEqual(self.fetch.call_count, 1)
        self.advance(3300)
        new = self.result()
        new["token"] = "replacement-token"
        self.fetch.side_effect = lambda: new
        self.manager.refresh()
        self.assertEqual(self.manager.credentials(), {"token": "replacement-token"})
        self.assertEqual(self.fetch.call_count, 2)

    def test_failure_retains_valid_token_with_backoff_then_expires(self):
        self.advance(3300)
        self.fetch.side_effect = RuntimeError("private-key-and-response-detail")
        with self.assertRaises(TokenUnavailable) as caught:
            self.manager.refresh()
        self.assertNotIn("private-key", str(caught.exception))
        self.assertEqual(self.manager.credentials()["token"], "synthetic-token")
        self.manager.refresh()
        self.assertEqual(self.fetch.call_count, 2)
        self.advance(5)
        with self.assertRaises(TokenUnavailable):
            self.manager.refresh()
        self.assertEqual(self.fetch.call_count, 3)
        self.advance(285)
        with self.assertRaises(TokenUnavailable):
            self.manager.credentials()

    def test_retry_recovers_without_restarting(self):
        self.advance(3300)
        self.fetch.side_effect = OSError("offline")
        with self.assertRaises(TokenUnavailable):
            self.manager.refresh()
        self.advance(5)
        self.fetch.side_effect = self.result
        self.manager.refresh()
        self.advance(300)
        self.assertEqual(self.manager.credentials()["token"], "synthetic-token")

    def test_session_deadline_stops_use_and_issuance(self):
        manager = self.make_manager(session_seconds=30)
        self.addCleanup(manager.close)
        self.advance(30)
        with self.assertRaises(TokenUnavailable):
            manager.credentials()
        before = self.fetch.call_count
        with self.assertRaises(TokenUnavailable):
            manager.refresh()
        self.assertEqual(self.fetch.call_count, before)

    def test_wall_clock_jump_cannot_extend_token_lifetime(self):
        self.wall += 3600
        with self.assertRaises(TokenUnavailable):
            self.manager.credentials()

    def test_concurrent_refresh_issues_only_once(self):
        self.advance(3300)
        entered, release = threading.Event(), threading.Event()
        def fetch():
            entered.set()
            if not release.wait(2):
                raise RuntimeError("test timeout")
            return self.result()
        self.fetch.side_effect = fetch
        errors = []
        def refresh():
            try:
                self.manager.refresh()
            except Exception as error:
                errors.append(error)
        first = threading.Thread(target=refresh)
        second = threading.Thread(target=refresh)
        first.start()
        try:
            self.assertTrue(entered.wait(2))
            second.start()
            self.assertEqual(self.manager.credentials()["token"], "synthetic-token")
        finally:
            release.set()
            first.join(2)
            if second.ident is not None:
                second.join(2)
        self.assertEqual(errors, [])
        self.assertEqual(self.fetch.call_count, 2)

    def test_background_worker_refreshes_and_stops(self):
        self.advance(3300)
        refreshed = threading.Event()
        def fetch():
            refreshed.set()
            return self.result()
        self.fetch.side_effect = fetch
        self.manager.start()
        self.assertTrue(refreshed.wait(2))
        self.manager.close()
        self.assertFalse(self.manager._thread.is_alive())
        with self.assertRaises(TokenUnavailable):
            self.manager.credentials()

    def test_malformed_or_excessive_grants_reject_startup(self):
        changes = [{"token": "bad\nheader"}, {"token": ""}, {"expires_at": "invalid"},
                   {"expires_at": "2023-11-14T22:13:20"},
                   {"repositories": [{"id": 999}]}, {"permissions": {"contents": "read"}},
                   {"permissions": {**CONFIG["permissions"], "administration": "write"}},
                   {"permissions": {**CONFIG["permissions"], "metadata": "write"}}]
        for change in changes:
            with self.subTest(change=change):
                self.fetch.side_effect = lambda: {**self.result(), **change}
                with self.assertRaisesRegex(TokenUnavailable, "refresh failed"):
                    self.make_manager()

    def test_engine_uses_latest_token_for_api_and_git_after_boundary_check(self):
        plan = make_plan({"auth": {"app": CONFIG}})
        provider = plan.instances[0].provider
        with patch.object(provider, "runtime", return_value=self.manager):
            engine = AuthEngine(plan, {})
        api = RequestView("https", "api.github.com", 443, "/repos/owner/repo", "GET")
        git = RequestView("https", "github.com", 443, "/owner/repo.git/git-receive-pack", "POST")
        self.assertEqual(engine.authenticate(api, (api.host, 443)).patch.headers[0][1],
                         "Bearer synthetic-token")
        self.advance(3300)
        self.fetch.side_effect = lambda: {**self.result(), "token": "replacement"}
        self.manager.refresh()
        value = engine.authenticate(git, (git.host, 443)).patch.headers[0][1]
        self.assertEqual(base64.b64decode(value.removeprefix("Basic ")), b"x-access-token:replacement")
        with self.assertRaisesRegex(ValueError, "authority mismatch"):
            engine.authenticate(api, ("other.invalid", 443))


class AppConfigTests(unittest.TestCase):
    def test_missing_scope_and_invalid_options_fail_closed(self):
        changes = [{"repository_ids": []}, {"repository_ids": [True]},
                   {"repository_ids": [456, 456]}, {"permissions": {}},
                   {"permissions": {"contents": "admin"}}, {"permissions": {"contents": []}},
                   {"installation_id": True}, {"session_seconds": 0}, {"session_seconds": False},
                   {"client_id": "bad\nissuer"}, {"private_key_file": ""},
                   {"api_origin": "https://untrusted.invalid"}]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ConfigError):
                make_plan({"auth": {"app": {**CONFIG, **change}}})
        for field in ("repository_ids", "permissions", "private_key_file", "client_id", "installation_id"):
            config = copy.deepcopy(CONFIG)
            del config[field]
            with self.subTest(missing=field), self.assertRaises(ConfigError):
                make_plan({"auth": {"app": config}})

    def test_no_token_environment_needed_or_secret_in_public_settings(self):
        plan = make_plan({"auth": {"app": CONFIG}})
        self.assertEqual(plan.secret_envs, ())
        self.assertNotIn("app.pem", json.dumps(plan.client.as_dict()))
        self.assertEqual(plan.client.as_dict()["env"]["GH_TOKEN"], "ghu_mahl_placeholder")

    def test_host_planner_snapshots_key_outside_public_plan(self):
        spec = importlib.util.spec_from_file_location("app_auth_config", CONTAINER / "auth_config.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out = root / "out"
            out.mkdir()
            source = root / "app.pem"
            source.write_text("synthetic-private-key")
            config_file = root / "auth.toml"
            # load_toml is mocked to isolate snapshot handling from TOML syntax.
            config_file.touch()
            plan = make_plan({"auth": {"app": CONFIG}})
            argv = ["auth_config", "--config", str(config_file), "--output-dir", str(out)]
            with patch.object(module, "load_toml", return_value=plan), patch.object(sys, "argv", argv), \
                    patch.dict(os.environ, {}, clear=True):
                self.assertEqual(module.main(), 0)
                self.assertEqual((out / "auth-key-0").read_text(), "synthetic-private-key")
                self.assertEqual((out / "auth-key-0").stat().st_mode & 0o777, 0o600)
                public = (out / "auth-plan.json").read_text()
                self.assertNotIn("synthetic-private-key", public)
                self.assertNotIn(str(root), public)
                self.assertEqual(json.loads(public)["auth"]["app"]["private_key_file"],
                                 "/run/mahl-secrets/auth-key-0")
                self.assertEqual(plan.config["auth"]["app"]["private_key_file"], "app.pem")

    def test_host_planner_rejects_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            os.mkfifo(root / "app.pem")
            (root / "auth.toml").write_text(APP_TOML)
            out = root / "out"
            out.mkdir()
            result = subprocess.run([sys.executable, "-B", str(CONTAINER / "auth_config.py"),
                                     "--config", str(root / "auth.toml"), "--output-dir", str(out)],
                                    capture_output=True, text=True, timeout=3)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Cannot read private_key_file", result.stderr)


APP_TOML = '''[auth.app]
provider = "github-app"
client_id = "Iv1.example"
installation_id = 123
private_key_file = "app.pem"
repository_ids = [456]
[auth.app.permissions]
contents = "write"
pull_requests = "write"
actions = "write"
'''


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "Requires proxy cryptography dependency")
class IssuerTests(unittest.TestCase):
    def test_issuer_signs_jwt_and_fixes_endpoint_scope_and_transport(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with tempfile.TemporaryDirectory() as root:
            pem = Path(root) / "app.pem"
            pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                             serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
            result = {"token": "synthetic-token", "expires_at": "2023-11-14T23:13:20Z",
                      "repositories": [{"id": 456}], "permissions": CONFIG["permissions"]}
            response = Mock(status=201)
            response.read.return_value = json.dumps(result).encode()
            opener = Mock()
            opener.open.return_value.__enter__ = Mock(return_value=response)
            opener.open.return_value.__exit__ = Mock(return_value=False)
            with patch("mahl_auth.github_app.urllib.request.build_opener", return_value=opener) as build:
                manager = InstallationToken({**CONFIG, "private_key_file": str(pem)}, wall=lambda: 1700000000)
                manager.close()
            request = opener.open.call_args.args[0]
            self.assertEqual(request.full_url, "https://api.github.com/app/installations/123/access_tokens")
            self.assertEqual(request.method, "POST")
            self.assertEqual(json.loads(request.data), {"repository_ids": [456], "permissions": CONFIG["permissions"]})
            self.assertEqual(opener.open.call_args.kwargs["timeout"], 10)
            self.assertEqual(build.call_args.args[0].proxies, {})
            self.assertIsInstance(build.call_args.args[1], NoRedirect)
            jwt = request.get_header("Authorization").removeprefix("Bearer ")
            header, claims, signature = jwt.split(".")
            decode = lambda value: base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            self.assertEqual(json.loads(decode(header))["alg"], "RS256")
            claims_value = json.loads(decode(claims))
            self.assertEqual(claims_value, {"iat": 1699999940, "exp": 1700000540, "iss": "Iv1.example"})
            key.public_key().verify(decode(signature), f"{header}.{claims}".encode(),
                                    padding.PKCS1v15(), hashes.SHA256())

    def test_redirects_never_forward_jwt(self):
        handler = NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, "https://other.invalid"))


if __name__ == "__main__":
    unittest.main()
