"""Provider and engine contracts run without mitmproxy, containers, or real tokens."""

import base64
from dataclasses import FrozenInstanceError, replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


CONTAINER = Path(__file__).resolve().parents[1] / "container"
sys.path.insert(0, str(CONTAINER))
from mahl_auth.client import apply_client, load_client
from mahl_auth.config import load_proxy_plan, load_toml, make_plan, read_secrets
from mahl_auth.engine import AuthEngine
from mahl_auth.model import AuthError, ConfigError, HeaderPatch, Origin, RequestView
sys.path.remove(str(CONTAINER))


def request(host="api.github.com", path="/user", *, scheme="https", port=443):
    return RequestView(scheme, host, port, path, "GET")


class ConfigTests(unittest.TestCase):
    def test_default_and_empty_configuration(self):
        plan = make_plan()
        self.assertEqual(plan.secret_envs, ("GH_TOKEN",))
        self.assertEqual(plan.client.as_dict()["env"]["GH_TOKEN"], "ghu_mahl_placeholder")
        empty = make_plan({"auth": {}})
        self.assertEqual(empty.secret_envs, ())
        self.assertEqual(empty.allow_hosts, r"(?!)")
        self.assertEqual(empty.client.as_dict(), {"env": {}, "git_rewrites": []})

    def test_unknown_provider_and_malformed_options_fail_closed(self):
        for config in (
            {}, [], {"auth": []}, {"auth": {}, "extra": True}, {"auth": {"bad.name": {"provider": "github"}}},
            {"auth": {"one": {}}}, {"auth": {"one": {"provider": "arbitrary.module"}}},
            {"auth": {"one": {"provider": "github", "typo": "secret-value"}}},
        ):
            with self.subTest(config=config), self.assertRaises(ConfigError) as error:
                make_plan(config)
            self.assertNotIn("secret-value", str(error.exception))

    def test_invalid_origins(self):
        for url in ("http://github.com", "https://github.com:0", "https://github.com:65536",
                    "https://github.com:bad", "https://github.com:", "https://user:secret@github.com",
                    "https://github.com?secret", "https://github.com#secret", "https://github.com?",
                    "https://github.com/../api", "https://github.com/%2fapi", "https://github.com./",
                    "https://*.github.com", "https://github.com\n", "https://github.com\\attacker.invalid"):
            with self.subTest(url=url), self.assertRaises(ConfigError):
                Origin.parse(url, api=True)
        with self.assertRaises(ConfigError):
            Origin.parse("https://github.com/api")
        self.assertEqual(Origin.parse("https://API.Example.com:8443/api/v3/", api=True),
                         Origin("api.example.com", 8443, "/api/v3"))

    def test_custom_web_requires_explicit_api(self):
        with self.assertRaises(ConfigError):
            make_plan({"auth": {"one": {"provider": "github", "web_origin": "https://company.example"}}})

    def test_token_names_are_validated(self):
        for name in ("", "-env", "NAME=value", "NAME\nOTHER", "LD_PRELOAD", "PYTHONPATH", "MAHL_AUTH_PLAN", "PATH"):
            with self.subTest(name=name), self.assertRaises(ConfigError):
                make_plan({"auth": {"one": {"provider": "github", "token_env": name}}})

    def test_mahl_environment_namespace_is_reserved(self):
        for name in ("MAHL_AUTH_PLAN", "MAHL_AUTH_READY", "MAHL_LOGIN_PORT",
                     "MAHL_EXPECT_MEMORY", "MAHL_CUSTOM_SETTING"):
            with self.subTest(name=name), self.assertRaises(ConfigError):
                make_plan({"auth": {"one": {"provider": "github", "token_env": name}}})

    def test_duplicate_authority_is_rejected_at_startup(self):
        with self.assertRaises(ConfigError):
            make_plan({"auth": {"one": {"provider": "github"}, "two": {"provider": "github"}}})

    def test_toml_and_proxy_json_have_the_same_plan(self):
        with tempfile.TemporaryDirectory() as root:
            config = Path(root) / "auth.toml"
            config.write_text('[auth.lab]\nprovider = "gitlab"\ntoken_env = "LAB_TOKEN"\n')
            plan = load_toml(config)
            proxy = Path(root) / "plan.json"
            proxy.write_text(json.dumps(plan.config))
            loaded = load_proxy_plan(proxy)
            self.assertEqual(loaded.secret_envs, ("LAB_TOKEN",))
            self.assertEqual(loaded.allow_hosts, plan.allow_hosts)
            self.assertEqual(loaded.client, plan.client)
            config.write_text('[auth.lab]\nprovider = "secret-value"\ninvalid syntax')
            with self.assertRaises(ConfigError) as error:
                load_toml(config)
            self.assertNotIn("secret-value", str(error.exception))

    def test_only_selected_secrets_are_required_and_consumed(self):
        plan = make_plan({"auth": {"lab": {"provider": "gitlab"}}})
        env = {"GITLAB_TOKEN": "lab-secret", "GH_TOKEN": "unrelated"}
        values = read_secrets(plan, env, consume=True)
        self.assertEqual(values, {"GITLAB_TOKEN": "lab-secret"})
        self.assertEqual(env, {"GH_TOKEN": "unrelated"})
        for token in ("", "secret\nvalue", "secret\rvalue", "secret\x00value"):
            env = {"GITLAB_TOKEN": token}
            with self.subTest(token=token), self.assertRaises(ConfigError) as error:
                read_secrets(plan, env, consume=True)
            self.assertEqual(env, {})
            self.assertNotIn("secret", str(error.exception).lower())

    def test_host_planner_never_serializes_credentials(self):
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run(
                [sys.executable, "-B", str(CONTAINER / "auth_config.py"), "--output-dir", root],
                env=dict(os.environ, GH_TOKEN="synthetic-test-token"), capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((Path(root) / "auth-secret-env").read_text(), "GH_TOKEN\n")
            self.assertNotIn("synthetic-test-token", (Path(root) / "auth-plan.json").read_text())
            self.assertNotIn("synthetic-test-token", result.stdout + result.stderr)


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.plan = make_plan({"auth": {"hub": {"provider": "github"}, "lab": {"provider": "gitlab"}}})
        self.engine = AuthEngine(self.plan, {"GH_TOKEN": "hub-secret", "GITLAB_TOKEN": "lab-secret"})

    def auth(self, view, upstream=None):
        return self.engine.authenticate(view, (view.host, view.port) if upstream is None else upstream)

    def test_github_and_gitlab_api_secrets_are_separate(self):
        hub = self.auth(request())
        lab = self.auth(request("gitlab.com", "/api/v4/user"))
        self.assertEqual(hub.patch.headers, (("Authorization", "Bearer hub-secret"),))
        self.assertEqual(lab.patch.headers, (("PRIVATE-TOKEN", "lab-secret"),))
        self.assertNotIn("secret", repr(hub))

    def test_git_smart_http_and_gitlab_subgroups(self):
        for host, path, credential in (
            ("github.com", "/owner/repo.git/", b"x-access-token:hub-secret"),
            ("gitlab.com", "/group/subgroup/repo.git/", b"oauth2:lab-secret"),
        ):
            for suffix in ("info/refs?service=git-upload-pack", "git-upload-pack", "git-receive-pack"):
                with self.subTest(host=host, suffix=suffix):
                    decision = self.auth(request(host, path + suffix))
                    value = dict(decision.patch.headers)["Authorization"]
                    self.assertEqual(base64.b64decode(value.removeprefix("Basic ")), credential)

    def test_nonmatching_routes_do_not_receive_any_credentials(self):
        for view in (request("example.com"), request("api.github.com.attacker.invalid"),
                     request(scheme="http"), request(port=8443), request("github.com", "/login"),
                     request("gitlab.com", "/login"), request("gitlab.com", "/api/v40/user"),
                     request("gitlab.com", "/group/repo.git")):
            with self.subTest(view=view):
                self.assertIsNone(self.auth(view))

    def test_mismatched_and_missing_upstream_fail_before_provider(self):
        for upstream in (("untrusted.invalid", 443), ("api.github.com", 8443), None):
            with self.subTest(upstream=upstream), self.assertRaises(AuthError):
                self.engine.authenticate(request(), upstream)

    def test_redirect_target_is_evaluated_independently(self):
        self.assertIsNotNone(self.auth(request()))
        self.assertIsNone(self.auth(request("logs.example.com", "/download")))

    def test_enterprise_api_prefix_and_nondefault_port(self):
        plan = make_plan({"auth": {"company": {
            "provider": "github", "web_origin": "https://git.example.com:8443",
            "api_origin": "https://git.example.com:8443/api/v3", "token_env": "COMPANY_TOKEN",
        }}})
        engine = AuthEngine(plan, {"COMPANY_TOKEN": "company-secret"})
        for path in ("/api/v3", "/api/v3/user", "/api/v3/git-upload-pack"):
            decision = engine.authenticate(request("git.example.com", path, port=8443), ("git.example.com", 8443))
            self.assertEqual(decision.authority, "git.example.com:8443")
            self.assertEqual(dict(decision.patch.headers)["Authorization"], "Bearer company-secret")
        for path in ("/api/v30/user", "/login"):
            self.assertIsNone(engine.authenticate(request("git.example.com", path, port=8443), ("git.example.com", 8443)))
        self.assertIn("GH_ENTERPRISE_TOKEN", plan.client.as_dict()["env"])
        self.assertNotIn("GH_TOKEN", plan.client.as_dict()["env"])

    def test_ambiguous_matches_are_rejected_not_first_wins(self):
        instance = self.plan.instances[0]
        duplicate = replace(instance.spec.rules[0], id="duplicate")
        broken = replace(instance, spec=replace(instance.spec, rules=instance.spec.rules + (duplicate,)))
        engine = AuthEngine(replace(self.plan, instances=(broken,)), {"GH_TOKEN": "hub-secret"})
        with self.assertRaises(AuthError):
            engine.authenticate(request(), ("api.github.com", 443))

    def test_provider_receives_only_own_readonly_secret_and_request(self):
        instance = self.plan.instances[0]
        seen = {}
        class Provider:
            def authenticate(inner, rule_id, view, secrets):
                seen.update(secrets)
                with self.assertRaises(TypeError):
                    secrets["token"] = "replacement"
                with self.assertRaises(FrozenInstanceError):
                    view.host = "other.invalid"
                return HeaderPatch((("Authorization", "test"),))
        instance = replace(instance, provider=Provider())
        plan = replace(self.plan, instances=(instance, self.plan.instances[1]))
        engine = AuthEngine(plan, {"GH_TOKEN": "hub-secret", "GITLAB_TOKEN": "lab-secret"})
        engine.authenticate(request(), ("api.github.com", 443))
        self.assertEqual(seen, {"token": "hub-secret"})

    def test_providers_cannot_return_routing_or_invalid_headers(self):
        for headers in ((("Host", "other.invalid"),), (("Content-Length", "0"),),
                        (("X-Token", "secret\r\nHost: other.invalid"),), (("Bad Header", "x"),),
                        (("X-Token", "a"), ("x-token", "b"))):
            with self.subTest(headers=headers):
                instance = self.plan.instances[0]
                class Provider:
                    def authenticate(inner, *args):
                        return HeaderPatch(headers)
                instance = replace(instance, provider=Provider())
                engine = AuthEngine(replace(self.plan, instances=(instance,)), {"GH_TOKEN": "hub-secret"})
                with self.assertRaises(AuthError):
                    engine.authenticate(request(), ("api.github.com", 443))

    def test_providers_cannot_remove_routing_headers(self):
        instance = self.plan.instances[0]
        class Provider:
            def authenticate(inner, *args):
                return HeaderPatch((), remove=("Host",))
        instance = replace(instance, provider=Provider())
        engine = AuthEngine(replace(self.plan, instances=(instance,)), {"GH_TOKEN": "hub-secret"})
        with self.assertRaises(AuthError):
            engine.authenticate(request(), ("api.github.com", 443))


class ClientTests(unittest.TestCase):
    def test_roundtrip_and_apply_public_plan_without_secret(self):
        plan = make_plan({"auth": {"lab": {"provider": "gitlab"}}})
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "client.json"
            path.write_text(json.dumps(plan.client.as_dict()))
            settings = load_client(path)
        self.assertEqual(settings, plan.client)
        env = {}
        apply_client(settings, env)
        self.assertEqual(env["GITLAB_TOKEN"], "glpat-mahl_placeholder")
        self.assertNotIn("GH_TOKEN", env)
        self.assertEqual(env["GIT_CONFIG_COUNT"], "2")
        for index, (prefix, target) in enumerate(settings.git_rewrites):
            self.assertEqual(env[f"GIT_CONFIG_KEY_{index}"], f"url.{target}.insteadOf")
            self.assertEqual(env[f"GIT_CONFIG_VALUE_{index}"], prefix)

    def test_rewrites_preserve_saved_config_and_do_not_persist_between_runs(self):
        with tempfile.TemporaryDirectory() as root:
            config = Path(root) / ".gitconfig"
            saved = "[user]\n    name = Saved User\n"
            config.write_text(saved)
            base_env = dict(os.environ, GIT_CONFIG_GLOBAL=str(config), GIT_CONFIG_NOSYSTEM="1",
                            GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="user.email",
                            GIT_CONFIG_VALUE_0="saved@example.com")
            for provider in ("github", "gitlab", None, "github"):
                plan = make_plan({"auth": {provider: {"provider": provider}} if provider else {}})
                env = dict(base_env)
                apply_client(plan.client, env)
                self.assertEqual(config.read_text(), saved)
                values = subprocess.run(["git", "config", "--list"], env=env,
                                        check=True, text=True, capture_output=True).stdout
                self.assertIn("user.name=Saved User", values)
                self.assertIn("user.email=saved@example.com", values)
                for host in ("github.com", "gitlab.com"):
                    key = f"url.https://{host}/.insteadof="
                    self.assertEqual(values.count(key), 2 if provider and host == provider + ".com" else 0)
                self.assertEqual(config.read_text(), saved)

    def test_rejects_executable_hooks_and_invalid_rewrites(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "client.json"
            for data in ({"setup_command": "arbitrary"}, {"env": {}, "git_rewrites": [["-evil", "https://gitlab.com/"]]},
                         {"env": {}, "git_rewrites": [["git@gitlab.com:", "http://gitlab.com/"]]}):
                path.write_text(json.dumps(data))
                with self.subTest(data=data), self.assertRaises(ConfigError):
                    load_client(path)


if __name__ == "__main__":
    unittest.main()
