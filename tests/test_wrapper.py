import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import tarfile
import time
import unittest


WRAPPER = Path(__file__).resolve().parents[1] / "bin" / "mahl"

FAKE_PODMAN = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import signal
import sys
import time

args = sys.argv[1:]
with open(os.environ["MAHL_TEST_LOG"], "a") as log:
    log.write(json.dumps(args) + "\n")
if args[0] == "info":
    print(os.environ.get("MAHL_TEST_CGROUPS", "v2 cpu memory pids"))
    sys.exit(int(os.environ.get("MAHL_TEST_INFO_STATUS", "0")))
if args[:2] == ["image", "exists"]:
    sys.exit(int(os.environ.get("MAHL_TEST_IMAGE_STATUS", "0")))
if args[:2] == ["image", "inspect"]:
    status = int(os.environ.get("MAHL_TEST_INSPECT_STATUS", "0"))
    if status:
        sys.exit(status)
    images = Path(os.environ["MAHL_TEST_IMAGES"])
    labels = json.loads(images.read_text()) if images.exists() else {}
    proxy_tag = os.environ.get("MAHL_PROXY_IMAGE", "localhost/mahl-proxy:local")
    target = "proxy" if args[-1] == proxy_tag else "agent"
    default = "v2:" + target + ":" + os.environ["MAHL_TEST_SOURCE_HASH"]
    key = args[args.index("--format") + 1].split('"')[1]
    image_labels = labels.get(args[-1], {"io.github.oakcask.mahlstick.build-fingerprint": default})
    print(os.environ.get("MAHL_TEST_LABEL", image_labels.get(key, "")))
if args[0] == "build":
    target = args[args.index("--target") + 1]
    context = sys.stdin.buffer.read()
    Path(os.environ["MAHL_TEST_CONTEXTS"], target + ".tar").write_bytes(context)
    if os.environ.get("MAHL_TEST_MUTATE_SOURCE"):
        Path(os.environ["MAHL_TEST_MUTATE_SOURCE"]).write_text("changed after snapshot")
    status = int(os.environ.get("MAHL_TEST_BUILD_STATUS", "0"))
    if status:
        sys.exit(status)
    images = Path(os.environ["MAHL_TEST_IMAGES"])
    labels = json.loads(images.read_text()) if images.exists() else {}
    key, value = args[args.index("--label") + 1].split("=", 1)
    labels[args[args.index("--tag") + 1]] = {key: value}
    images.write_text(json.dumps(labels))
if args[0] == "create":
    if os.environ.get("MAHL_TEST_CREATE_FAIL"):
        sys.exit(125)
    Path(args[args.index("--cidfile") + 1]).write_text("test-container")
if args[0] == "run":
    Path(args[args.index("--cidfile") + 1]).write_text("test-proxy")
    if os.environ.get("MAHL_TEST_PROXY_FAIL"):
        sys.exit(125)
    mount = args[args.index("--mount") + 1]
    shared = Path(mount.split("src=", 1)[1].split(",dst=", 1)[0])
    if os.environ.get("MAHL_TEST_PROXY_STAGE"):
        (shared / "startup-stage").write_text(os.environ["MAHL_TEST_PROXY_STAGE"] + "\n")
        sys.exit(0)
    (shared / "ca.pem").write_text("public test certificate")
    (shared / "client.json").write_text('{"env": {}, "git_rewrites": []}')
    config_mount = next(arg for arg in args if "dst=/run/mahl-auth.json" in arg)
    config_path = Path(config_mount.split("src=", 1)[1].split(",dst=", 1)[0])
    Path(os.environ["MAHL_TEST_AUTH_PLAN"]).write_bytes(config_path.read_bytes())
    (shared / "ready").touch()
if args[0] == "inspect":
    if os.environ.get("MAHL_TEST_PROXY_INSPECT_FAIL"):
        sys.exit(125)
    print(os.environ.get("MAHL_TEST_PROXY_STATE", "running 0 false"))
if args[0] == "logs":
    print("synthetic proxy startup log")
if args[0] == "start":
    if os.environ.get("MAHL_TEST_SHARED_SYMLINK"):
        calls = [json.loads(line) for line in Path(os.environ["MAHL_TEST_LOG"]).read_text().splitlines()]
        proxy = next(call for call in reversed(calls) if call[0] == "run")
        state = Path(proxy[proxy.index("--cidfile") + 1]).parent
        shared = state / "shared"
        for child in shared.iterdir():
            child.unlink()
        shared.rmdir()
        shared.symlink_to(os.environ["MAHL_TEST_SHARED_SYMLINK"], target_is_directory=True)
    if os.environ.get("MAHL_TEST_BLOCK"):
        Path(os.environ["MAHL_TEST_PID"]).write_text(str(os.getpid()))
        while True:
            signal.pause()
    if os.environ.get("MAHL_TEST_STDIN"):
        sys.stdout.write(sys.stdin.read())
    sys.exit(int(os.environ.get("MAHL_TEST_EXIT", "0")))
if args[0] == "stop" and os.environ.get("MAHL_TEST_BLOCK"):
    os.kill(int(Path(os.environ["MAHL_TEST_PID"]).read_text()), signal.SIGTERM)
'''


class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / "project with spaces"
        self.workspace.mkdir()
        # Use an isolated installation so source-change tests never edit the repo.
        self.source = self.root / "installation with spaces"
        (self.source / "bin").mkdir(parents=True)
        (self.source / "container").mkdir()
        self.wrapper = self.source / "bin" / "mahl"
        shutil.copy2(WRAPPER, self.wrapper)
        shutil.copy2(WRAPPER.with_name("mahl-build-context"),
                     self.source / "bin" / "mahl-build-context")
        shutil.copy2(WRAPPER.parent.parent / "Dockerfile", self.source / "Dockerfile")
        shutil.copytree(WRAPPER.parent.parent / "container", self.source / "container",
                        dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"))
        self.contexts = self.root / "build-contexts"
        self.contexts.mkdir()
        self.tools = self.root / "tools"
        self.tools.mkdir()
        podman = self.tools / "podman"
        podman.write_text(FAKE_PODMAN)
        podman.chmod(0o755)
        # Tests also work in CI running as root; the actual wrapper rejects root.
        id_tool = self.tools / "id"
        id_tool.write_text(
            '#!/bin/sh\ncase "$1" in\n'
            '  -u) echo "${MAHL_TEST_UID:-2000}" ;;\n'
            '  -g) echo "${MAHL_TEST_GID:-3000}" ;;\n'
            '  *) exit 1 ;;\nesac\n'
        )
        id_tool.chmod(0o755)
        self.log = self.root / "calls.jsonl"
        self.env = dict(
            {name: value for name, value in os.environ.items() if not name.startswith("MAHL_")},
            PATH=str(self.tools) + os.pathsep + os.environ["PATH"],
            TMPDIR=str(self.root),
            MAHL_TEST_LOG=str(self.log),
            MAHL_TEST_CONTEXTS=str(self.contexts),
            MAHL_TEST_AUTH_PLAN=str(self.root / "auth-plan.json"),
            MAHL_TEST_IMAGES=str(self.root / "images.json"),
            MAHL_TEST_SOURCE_HASH=self.source_hash(),
            MAHL_TEST_PID=str(self.root / "attach.pid"),
            GH_TOKEN="test-secret-not-for-container",
            HTTPS_PROXY="http://test-secret-proxy.invalid",
        )

    def source_hash(self):
        context = subprocess.run(
            ["bash", str(self.source / "bin" / "mahl-build-context"), str(self.source)],
            check=True, capture_output=True,
        ).stdout
        return hashlib.sha256(context).hexdigest()

    def run_mahl(self, *args, online=False, **extra):
        return subprocess.run(
            [str(self.wrapper), *([] if online else ["--offline"]), *args], cwd=self.workspace,
            env=dict(self.env, **extra), input="stdin data\n",
            text=True, capture_output=True, timeout=10,
        )

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def assert_clean(self):
        self.assertEqual(list(self.root.glob("mahl.*")), [])

    def test_help_uses_mahl_names_without_starting_podman(self):
        result = self.run_mahl("--help", online=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("Usage: mahl "))
        for name in ("MAHL_IMAGE", "MAHL_PROXY_IMAGE", "MAHL_STATE_VOLUME",
                     "MAHL_AUTH_CONFIG", "MAHL_LOGIN_PORT", "MAHL_MEMORY", "MAHL_SETUP_SCRIPT",
                     "MAHL_HOME_VOLUME"):
            self.assertIn(name, result.stdout)
        self.assertFalse(self.log.exists())

    def test_default_images_and_runtime_paths_use_mahl_names(self):
        result = self.run_mahl(online=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        agent = next(call for call in calls if call[0] == "create")
        proxy = next(call for call in calls if call[0] == "run")
        self.assertEqual(agent[-1], "localhost/mahl:local")
        self.assertEqual(proxy[-1], "localhost/mahl-proxy:local")
        for call, role in ((agent, "agent"), (proxy, "proxy")):
            name = call[call.index("--name") + 1]
            self.assertRegex(name, rf"^mahl\.[A-Za-z0-9]+-{role}$")
            control = Path(call[call.index("--cidfile") + 1]).parent
            self.assertEqual(name, f"{control.name}-{role}")
        proxy_mounts = [proxy[i + 1] for i, arg in enumerate(proxy) if arg == "--mount"]
        self.assertTrue(any(mount.endswith("dst=/run/mahl-proxy") for mount in proxy_mounts))
        self.assertTrue(any(mount.endswith("dst=/run/mahl-auth.json,ro") for mount in proxy_mounts))
        self.assertIn("MAHL_AUTH_PLAN=/run/mahl-auth.json", proxy)
        self.assert_clean()

    def test_workspace_permissions_arguments_and_stdin(self):
        result = self.run_mahl(
            "--offline", "--", "bash", "-c", "printf '%s' 'a b'",
            MAHL_TEST_STDIN="1",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "stdin data\n")
        calls = self.calls()
        create = next(call for call in calls if call[0] == "create")
        self.assertIn(f"type=bind,src={self.workspace},dst=/work", create)
        for flag, value in (
            ("--userns", "keep-id"),
            ("--user", "2000:3000"), ("--pid", "private"),
            ("--runtime", "crun"), ("--group-add", "keep-groups"),
            ("--cap-drop", "all"), ("--network", "none"),
        ):
            self.assertEqual(create[create.index(flag) + 1], value)
        self.assertIn("--init", create)
        self.assertIn("--read-only", create)
        self.assertIn("--http-proxy=false", create)
        self.assertNotIn("--tty", create)
        self.assertNotIn("--env-host", create)
        self.assertNotIn("test-secret", json.dumps(create))
        self.assertEqual(create[-3:], ["bash", "-c", "printf '%s' 'a b'"])
        self.assertEqual([call[0] for call in calls],
                         ["info", "image", "image", "create", "start", "stop", "rm"])
        self.assert_clean()

    def test_home_is_rejected_by_directory_identity(self):
        alias = self.root / "home-alias"
        alias.symlink_to(self.workspace, target_is_directory=True)
        for home in (str(self.workspace), str(alias), str(alias) + "/", str(alias) + "/."):
            with self.subTest(home=home):
                result = self.run_mahl(HOME=home)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("rather than the filesystem root or your home", result.stderr)
                self.assertFalse(self.log.exists())
                self.assert_clean()

    def test_tmpdir_in_workspace_is_rejected_before_podman(self):
        nested = self.workspace / "tmp"
        nested.mkdir()
        alias = self.root / "temporary-alias"
        alias.symlink_to(nested, target_is_directory=True)
        for temporary in (self.workspace, nested, alias):
            for mode in ("--offline", "--login", None):
                with self.subTest(temporary=temporary, mode=mode):
                    args = (mode,) if mode else ()
                    result = self.run_mahl(*args, online=True, TMPDIR=str(temporary))
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("TMPDIR must be outside the workspace", result.stderr)
                    self.assertFalse(self.log.exists())
                    self.assertEqual(list(self.workspace.rglob("mahl.*")), [])
                    self.assert_clean()

    def test_invalid_tmpdir_is_rejected_before_podman(self):
        not_directory = self.root / "regular-file"
        not_directory.write_text("not a directory")
        for temporary in (self.root / "missing", not_directory):
            with self.subTest(temporary=temporary):
                result = self.run_mahl(TMPDIR=str(temporary))
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("TMPDIR must name an accessible directory", result.stderr)
                self.assertFalse(self.log.exists())
                self.assert_clean()

    def test_root_workspace_is_rejected_before_podman(self):
        self.workspace = Path("/")
        result = self.run_mahl()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("rather than the filesystem root or your home", result.stderr)
        self.assertFalse(self.log.exists())
        self.assert_clean()

    def test_tmpdir_symlink_is_resolved_for_control_paths(self):
        alias = self.workspace / "temporary-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        result = self.run_mahl(online=True, TMPDIR=str(alias))
        self.assertEqual(result.returncode, 0, result.stderr)
        for call in self.calls():
            if call[0] in ("run", "create"):
                state = Path(call[call.index("--cidfile") + 1]).parent
                self.assertEqual(state.parent, self.root.resolve())
        self.assert_clean()

    def test_tmpdir_with_workspace_name_prefix_is_allowed(self):
        temporary = self.root / (self.workspace.name + "-tmp")
        temporary.mkdir()
        result = self.run_mahl(TMPDIR=str(temporary))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(temporary.iterdir()), [])
        self.assert_clean()

    def test_cleanup_does_not_follow_shared_directory_symlink(self):
        outside = self.root / "outside-workspace"
        outside.mkdir()
        for name in ("ca.pem", "ready", "proxy.sock"):
            (outside / name).write_text("must survive")
        for status in (0, 42):
            with self.subTest(status=status):
                result = self.run_mahl(
                    online=True, MAHL_TEST_SHARED_SYMLINK=str(outside), MAHL_TEST_EXIT=str(status),
                )
                self.assertEqual(result.returncode, status, result.stderr)
                for name in ("ca.pem", "ready", "proxy.sock"):
                    self.assertEqual((outside / name).read_text(), "must survive")
                self.assert_clean()

    def test_exit_status_is_preserved(self):
        result = self.run_mahl(MAHL_TEST_EXIT="42")
        self.assertEqual(result.returncode, 42, result.stderr)
        self.assertEqual(self.calls()[-1][0], "rm")
        self.assert_clean()

    def test_build_when_missing_uses_launcher_context(self):
        result = self.run_mahl(MAHL_TEST_IMAGE_STATUS="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        build = next(call for call in self.calls() if call[0] == "build")
        self.assertEqual(build[-1], "-")
        self.assertEqual(build[build.index("--file") + 1], "Dockerfile")
        with tarfile.open(self.contexts / "agent.tar") as context:
            self.assertEqual(context.extractfile("Dockerfile").read(),
                             (self.source / "Dockerfile").read_bytes())

    def builds(self):
        return [call for call in self.calls() if call[0] == "build"]

    def test_matching_fingerprints_skip_build_for_both_targets(self):
        result = self.run_mahl(online=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.builds(), [])
        inspections = [call for call in self.calls() if call[:2] == ["image", "inspect"]]
        self.assertEqual(len(inspections), 2)
        self.assertTrue(all("io.github.oakcask.mahlstick.build-fingerprint" in call[3] for call in inspections))

    def test_legacy_label_rebuilds_once_then_reuses_both_targets(self):
        Path(self.env["MAHL_TEST_IMAGES"]).write_text(json.dumps({
            f"localhost/mahl{suffix}:local": {
                "io.mahl.build-fingerprint": f"v2:{target}:{self.source_hash()}",
            }
            for suffix, target in (("", "agent"), ("-proxy", "proxy"))
        }))
        for attempt in range(2):
            self.log.unlink(missing_ok=True)
            result = self.run_mahl(online=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(self.builds()), 2 if attempt == 0 else 0)
            for call in self.builds():
                target = call[call.index("--target") + 1]
                self.assertIn(
                    f"io.github.oakcask.mahlstick.build-fingerprint=v2:{target}:{self.source_hash()}",
                    call,
                )
            self.assert_clean()

    def test_missing_or_stale_fingerprint_rebuilds_both_targets(self):
        for label in ("", "old-version", "v1:agent:" + self.source_hash()):
            with self.subTest(label=label):
                self.log.unlink(missing_ok=True)
                result = self.run_mahl(online=True, MAHL_TEST_LABEL=label)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Rebuilding", result.stderr)
                builds = self.builds()
                self.assertEqual([call[call.index("--target") + 1] for call in builds], ["agent", "proxy"])
                for call in builds:
                    target = call[call.index("--target") + 1]
                    self.assertIn(f"io.github.oakcask.mahlstick.build-fingerprint=v2:{target}:{self.source_hash()}", call)
                self.assert_clean()

    def test_changed_sources_rebuild_once_then_reuse(self):
        for name in ("Dockerfile", "container/agent.py", "container/proxy.py"):
            with self.subTest(source=name):
                path = self.source / name
                path.write_text(path.read_text() + "\n# changed\n")
                for attempt in range(2):
                    self.log.unlink(missing_ok=True)
                    result = self.run_mahl(online=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(len(self.builds()), 2 if attempt == 0 else 0)
                self.assert_clean()

    def test_dependency_version_changes_trigger_rebuild(self):
        for old, new in (("FREEHAND_VERSION=0.1.2", "FREEHAND_VERSION=0.1.3"),
                         ("MITMPROXY_VERSION=12.3.1", "MITMPROXY_VERSION=12.3.2")):
            with self.subTest(version=old):
                path = self.source / "Dockerfile"
                original = path.read_text()
                self.assertIn(old, original)
                path.write_text(original.replace(old, new))
                self.log.unlink(missing_ok=True)
                result = self.run_mahl(online=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(len(self.builds()), 2)

    def test_python_file_addition_rename_and_removal_change_fingerprint(self):
        path = self.source / "container" / "extra.py"
        renamed = path.with_name("renamed.py")
        for change in (lambda: path.write_text("# extra\n"), lambda: path.rename(renamed), renamed.unlink):
            change()
            self.log.unlink(missing_ok=True)
            result = self.run_mahl()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(self.builds()), 1)

    def test_nested_packages_and_assets_change_fingerprint(self):
        package = self.source / "container" / "providers" / "github"
        package.mkdir(parents=True)
        for name in ("__init__.py", "defaults.toml", "template.json"):
            path = package / name
            renamed = package / ("renamed-" + name)
            changes = (
                lambda: path.write_text("initial"),
                lambda: path.write_text("changed"),
                lambda: path.rename(renamed),
                renamed.unlink,
            )
            for change in changes:
                with self.subTest(name=name, change=change):
                    change()
                    self.log.unlink(missing_ok=True)
                    result = self.run_mahl(online=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(len(self.builds()), 2)
                    self.log.unlink()
                    result = self.run_mahl(online=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(self.builds(), [])
                    self.assert_clean()

    def test_both_builds_hash_and_consume_the_same_snapshot(self):
        source = self.source / "container" / "agent.py"
        original = source.read_bytes()
        result = self.run_mahl("--build", online=True, MAHL_TEST_MUTATE_SOURCE=str(source))
        self.assertEqual(result.returncode, 0, result.stderr)
        contexts = [(self.contexts / (target + ".tar")).read_bytes()
                    for target in ("agent", "proxy")]
        self.assertEqual(contexts[0], contexts[1])
        for call, context in zip(self.builds(), contexts):
            target = call[call.index("--target") + 1]
            digest = hashlib.sha256(context).hexdigest()
            self.assertIn(f"io.github.oakcask.mahlstick.build-fingerprint=v2:{target}:{digest}", call)
        with tarfile.open(self.contexts / "agent.tar") as context:
            self.assertEqual(context.extractfile("container/agent.py").read(), original)
            self.assertNotIn("bin", context.getnames())
        self.assertNotEqual(source.read_bytes(), original)
        self.assert_clean()

    def test_input_selection_changes_need_no_wrapper_changes(self):
        extra = self.source / "extra.toml"
        extra.write_text("new build input")
        helper = self.source / "bin" / "mahl-build-context"
        helper.write_text(helper.read_text().replace(
            "-- Dockerfile container", "-- Dockerfile container extra.toml",
        ))
        result = self.run_mahl()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.builds()), 1)
        with tarfile.open(self.contexts / "agent.tar") as context:
            self.assertEqual(context.extractfile("extra.toml").read(), extra.read_bytes())
        self.log.unlink()
        result = self.run_mahl()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.builds(), [])
        self.assert_clean()

    def test_build_context_does_not_consume_command_stdin(self):
        result = self.run_mahl("--build", MAHL_TEST_STDIN="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "stdin data\n")
        self.assert_clean()

    def test_failed_context_helper_does_not_inspect_or_start_images(self):
        # Even a helper that emits partial output must fail closed.
        helper = self.source / "bin" / "mahl-build-context"
        for code in ("printf partial; exit 1\n", None):
            with self.subTest(code=code):
                if code is None:
                    helper.unlink()
                else:
                    helper.write_text(code)
                self.log.unlink(missing_ok=True)
                result = self.run_mahl()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Cannot fingerprint image sources", result.stderr)
                self.assertEqual([call[0] for call in self.calls()], ["info"])
                self.assert_clean()

    def test_timestamps_unrelated_files_and_installation_path_do_not_rebuild(self):
        for path in self.source.rglob("*.py"):
            os.utime(path, (1, 1))
        (self.source / "README.md").write_text("not a build input")
        cache = self.source / "container" / "__pycache__"
        cache.mkdir()
        (cache / "agent.pyc").write_bytes(b"not a build input")
        moved = self.root / "moved installation"
        self.source.rename(moved)
        self.source = moved
        self.wrapper = moved / "bin" / "mahl"
        result = self.run_mahl()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.builds(), [])

    def test_target_is_part_of_fingerprint(self):
        result = self.run_mahl(online=True, MAHL_TEST_LABEL="v2:agent:" + self.source_hash())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([call[call.index("--target") + 1] for call in self.builds()], ["proxy"])

    def test_force_build_skips_image_inspection_and_preserves_cache(self):
        result = self.run_mahl("--build", online=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.builds()), 2)
        self.assertFalse(any(call[0] == "image" for call in self.calls()))
        self.assertFalse(any("--no-cache" in call for call in self.builds()))

    def test_offline_and_login_rebuild_only_agent(self):
        for mode in ("--offline", "--login"):
            with self.subTest(mode=mode):
                self.log.unlink(missing_ok=True)
                result = self.run_mahl(mode, online=True, MAHL_TEST_LABEL="")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual([call[call.index("--target") + 1] for call in self.builds()], ["agent"])

    def test_custom_image_tags_are_checked_and_rebuilt(self):
        result = self.run_mahl(online=True, MAHL_IMAGE="localhost/custom-agent:dev",
                              MAHL_PROXY_IMAGE="localhost/custom-proxy:dev", MAHL_TEST_LABEL="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([call[call.index("--tag") + 1] for call in self.builds()],
                         ["localhost/custom-agent:dev", "localhost/custom-proxy:dev"])

    def test_setup_script_rebuilds_reuses_and_returns_to_default(self):
        script = self.root / "custom setup.sh"
        script.write_text("apt-get update\n")
        original = (self.source / "Dockerfile").read_bytes()
        for attempt in range(2):
            self.log.unlink(missing_ok=True)
            result = self.run_mahl(MAHL_SETUP_SCRIPT=str(script))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(self.builds()), 1 if attempt == 0 else 0)
            self.assert_clean()
        with tarfile.open(self.contexts / "agent.tar") as context:
            self.assertEqual(context.extractfile("mahl-setup.sh").read(), script.read_bytes())
            self.assertTrue(context.extractfile("Dockerfile").read().startswith(original))
        script.write_text("apt-get update\napt-get install -y tree\n")
        self.log.unlink()
        result = self.run_mahl(MAHL_SETUP_SCRIPT=str(script))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.builds()), 1)
        self.log.unlink()
        result = self.run_mahl()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.builds()), 1)
        with tarfile.open(self.contexts / "agent.tar") as context:
            self.assertNotIn("mahl-setup.sh", context.getnames())
            self.assertEqual(context.extractfile("Dockerfile").read(), original)

    def test_relative_setup_path_is_relative_to_invocation_directory(self):
        script = self.workspace / "setup with spaces.sh"
        script.write_text("echo custom\n")
        result = self.run_mahl(MAHL_SETUP_SCRIPT=script.name)
        self.assertEqual(result.returncode, 0, result.stderr)
        with tarfile.open(self.contexts / "agent.tar") as context:
            self.assertEqual(context.extractfile("mahl-setup.sh").read(), script.read_bytes())

    def test_workspace_setup_script_is_never_automatically_executed(self):
        (self.workspace / "setup.sh").write_text("exit 99\n")
        result = self.run_mahl()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.builds(), [])

    def test_invalid_setup_does_not_start_stale_image(self):
        for path in ("", str(self.root / "missing.sh"), str(self.root)):
            with self.subTest(path=path):
                self.log.unlink(missing_ok=True)
                result = self.run_mahl(MAHL_SETUP_SCRIPT=path)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("MAHL_SETUP_SCRIPT", result.stderr)
                self.assertEqual([call[0] for call in self.calls()], ["info"])
                self.assert_clean()

    def test_custom_builds_share_snapshot_and_preserve_runtime_isolation(self):
        script = self.root / "setup.sh"
        script.write_text("echo original\n")
        result = self.run_mahl("--build", online=True, MAHL_SETUP_SCRIPT=str(script),
                               MAHL_TEST_MUTATE_SOURCE=str(script))
        self.assertEqual(result.returncode, 0, result.stderr)
        agent = (self.contexts / "agent.tar").read_bytes()
        self.assertEqual(agent, (self.contexts / "proxy.tar").read_bytes())
        with tarfile.open(self.contexts / "agent.tar") as context:
            self.assertEqual(context.extractfile("mahl-setup.sh").read(), b"echo original\n")
            dockerfile = context.extractfile("Dockerfile").read().decode()
            self.assertGreater(dockerfile.index("RUN /bin/sh /opt/mahl-setup.sh"),
                               dockerfile.index("FROM base AS agent"))
        create = next(call for call in self.calls() if call[0] == "create")
        self.assertIn("--read-only", create)
        self.assertEqual(create[create.index("--user") + 1], "2000:3000")
        self.assertNotIn(str(script), create)
        self.assert_clean()

    def test_fingerprint_inspection_failure_does_not_build_or_start(self):
        result = self.run_mahl(MAHL_TEST_INSPECT_STATUS="125")
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertIn("Cannot inspect image fingerprint", result.stderr)
        self.assertEqual([call[0] for call in self.calls()], ["info", "image", "image"])
        self.assert_clean()

    def test_failed_rebuild_does_not_start_stale_image(self):
        result = self.run_mahl(MAHL_TEST_LABEL="old", MAHL_TEST_BUILD_STATUS="125")
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertEqual(self.calls()[-1][0], "build")
        self.assertFalse(any(call[0] in ("run", "create") for call in self.calls()))
        self.assert_clean()

    def test_missing_build_source_fails_before_image_check(self):
        (self.source / "Dockerfile").unlink()
        result = self.run_mahl(MAHL_STATE_VOLUME="explicit-state")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Cannot fingerprint image sources", result.stderr)
        self.assertEqual([call[0] for call in self.calls()], ["info"])
        self.assert_clean()

    def test_inspection_failure_does_not_build(self):
        result = self.run_mahl(MAHL_TEST_IMAGE_STATUS="125")
        self.assertEqual(result.returncode, 125)
        self.assertEqual(len(self.calls()), 2)

    def test_create_failure_does_not_start(self):
        result = self.run_mahl(MAHL_TEST_CREATE_FAIL="1")
        self.assertEqual(result.returncode, 125, result.stderr)
        self.assertEqual([call[0] for call in self.calls()], ["info", "image", "image", "create"])
        self.assert_clean()

    def test_signal_stops_container_and_removes_state(self):
        process = subprocess.Popen(
            [str(self.wrapper), "--offline"], cwd=self.workspace,
            env=dict(self.env, MAHL_TEST_BLOCK="1"),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 5
            while not Path(self.env["MAHL_TEST_PID"]).exists():
                if process.poll() is not None or time.monotonic() > deadline:
                    self.fail("Wrapper did not reach attached state")
                time.sleep(0.02)
            process.send_signal(signal.SIGTERM)
            _, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 143, stderr)
            self.assertEqual([call[0] for call in self.calls()][-2:], ["stop", "rm"])
            self.assert_clean()
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
            pid_file = Path(self.env["MAHL_TEST_PID"])
            if pid_file.exists():
                try:
                    os.kill(int(pid_file.read_text()), signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def test_token_only_goes_to_proxy_and_both_containers_are_removed(self):
        result = self.run_mahl(online=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        proxy = next(call for call in calls if call[0] == "run")
        agent = next(call for call in calls if call[0] == "create")
        self.assertIn("GH_TOKEN", proxy)
        self.assertNotIn("GH_TOKEN", agent)
        self.assertNotIn("test-secret", json.dumps(calls))
        self.assertEqual(agent[agent.index("--network") + 1], "none")
        agent_mounts = [agent[i + 1] for i, arg in enumerate(agent) if arg == "--mount"]
        self.assertTrue(any(mount.endswith("dst=/run/mahl-proxy,ro") for mount in agent_mounts))
        self.assertEqual(len([call for call in calls if call[0] == "rm"]), 2)
        self.assert_clean()

    def auth_config(self, text):
        path = self.root / "auth config.toml"
        path.write_text(text)
        return str(path)

    def test_gitlab_only_passes_its_selected_secret(self):
        config = self.auth_config('[auth.lab]\nprovider = "gitlab"\ntoken_env = "LAB_TOKEN"\n')
        result = self.run_mahl(online=True, MAHL_AUTH_CONFIG=config,
                              GH_TOKEN="", LAB_TOKEN="lab-test-secret")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        proxy = next(call for call in calls if call[0] == "run")
        agent = next(call for call in calls if call[0] == "create")
        self.assertIn("LAB_TOKEN", proxy)
        self.assertNotIn("GH_TOKEN", proxy)
        self.assertNotIn("LAB_TOKEN", agent)
        self.assertFalse(any("mahl-auth.json" in arg for arg in agent))
        self.assertNotIn("lab-test-secret", json.dumps(calls))
        self.assertNotIn("lab-test-secret", (self.root / "auth-plan.json").read_text())
        self.assert_clean()

    def test_multiple_instances_pass_all_and_only_required_secrets(self):
        config = self.auth_config(
            '[auth.github]\nprovider = "github"\n'
            '[auth.lab]\nprovider = "gitlab"\ntoken_env = "LAB_TOKEN"\n'
        )
        result = self.run_mahl(online=True, MAHL_AUTH_CONFIG=config,
                              LAB_TOKEN="lab-test-secret", UNUSED_TOKEN="unused-test-secret")
        self.assertEqual(result.returncode, 0, result.stderr)
        proxy = next(call for call in self.calls() if call[0] == "run")
        self.assertIn("GH_TOKEN", proxy)
        self.assertIn("LAB_TOKEN", proxy)
        self.assertNotIn("UNUSED_TOKEN", proxy)
        self.assertNotIn("lab-test-secret", json.dumps(self.calls()))
        self.assert_clean()

    def test_empty_auth_configuration_needs_no_tokens(self):
        result = self.run_mahl(online=True, GH_TOKEN="", MAHL_AUTH_CONFIG=self.auth_config('[auth]\n'))
        self.assertEqual(result.returncode, 0, result.stderr)
        proxy = next(call for call in self.calls() if call[0] == "run")
        self.assertNotIn("GH_TOKEN", proxy)
        self.assertEqual(json.loads((self.root / "auth-plan.json").read_text()), {"auth": {}})
        self.assert_clean()

    def test_invalid_auth_configuration_and_missing_secrets_fail_before_podman(self):
        for text in ('[auth.lab]\nprovider = "gitlab"\n',
                     '[auth.lab]\nprovider = "unknown-test-secret"\n',
                     '[auth.lab]\nprovider = "github"\ntoken_env = "BAD=unknown-test-secret"\n',
                     '[auth.lab]\nprovider = "github"\nweb_origin = "https://secret@github.com"\n'):
            with self.subTest(text=text):
                result = self.run_mahl(online=True, MAHL_AUTH_CONFIG=self.auth_config(text),
                                      GITLAB_TOKEN="")
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertNotIn("unknown-test-secret", result.stderr)
                self.assertFalse(self.log.exists())
                self.assert_clean()

    def test_offline_and_login_do_not_parse_auth_config_or_require_secrets(self):
        for mode in ("--offline", "--login"):
            result = self.run_mahl(mode, online=True, GH_TOKEN="", MAHL_AUTH_CONFIG="/missing/auth.toml")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_clean()

    def test_github_app_key_is_mounted_only_in_proxy_and_not_built_or_serialized(self):
        from test_github_app import APP_TOML
        key = self.root / "app.pem"
        key.write_text("synthetic-app-private-key")
        config = self.root / "app.toml"
        config.write_text(APP_TOML)
        result = self.run_mahl("--build", online=True, GH_TOKEN="", MAHL_AUTH_CONFIG=str(config))
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        proxy = next(call for call in calls if call[0] == "run")
        agent = next(call for call in calls if call[0] == "create")
        mounts = [arg for arg in proxy if "dst=/run/mahl-secrets/" in arg]
        self.assertEqual(len(mounts), 1)
        self.assertTrue(mounts[0].endswith("dst=/run/mahl-secrets/auth-key-0,ro"))
        self.assertNotIn("mahl-secrets", json.dumps(agent))
        self.assertNotIn("GH_TOKEN", proxy)
        self.assertNotIn(str(key), json.dumps(calls))
        self.assertNotIn("synthetic-app-private-key", json.dumps(calls) + result.stderr + result.stdout)
        saved = Path(self.env["MAHL_TEST_AUTH_PLAN"]).read_text()
        self.assertNotIn("synthetic-app-private-key", saved)
        self.assertNotIn(str(key), saved)
        for target in ("agent", "proxy"):
            self.assertNotIn(b"synthetic-app-private-key", (self.contexts / (target + ".tar")).read_bytes())
        self.assert_clean()

    def test_github_app_diagnostics_are_rejected_before_podman(self):
        from test_github_app import APP_TOML
        config = self.root / "app.toml"
        config.write_text(APP_TOML)
        result = self.run_mahl(online=True, GH_TOKEN="", MAHL_AUTH_CONFIG=str(config),
                               MAHL_PROXY_DIAGNOSTICS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot be used in diagnostic mode", result.stderr)
        self.assertFalse(self.log.exists())
        self.assert_clean()

    def test_online_requires_host_token_before_starting(self):
        result = self.run_mahl(online=True, GH_TOKEN="")
        self.assertEqual(result.returncode, 2)
        self.assertIn("ghtkn exec", result.stderr)
        self.assertFalse(self.log.exists())

    def test_proxy_failure_cleans_up_without_starting_agent(self):
        result = self.run_mahl(online=True, MAHL_TEST_PROXY_FAIL="1")
        self.assertEqual(result.returncode, 125, result.stderr)
        calls = self.calls()
        self.assertNotIn("create", [call[0] for call in calls])
        self.assertEqual(calls[-1][0], "rm")
        self.assert_clean()

    def test_proxy_diagnostics_refuse_real_credentials_before_podman(self):
        result = self.run_mahl(online=True, MAHL_PROXY_DIAGNOSTICS="1")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("literal mahl-diagnostic", result.stderr)
        self.assertFalse(self.log.exists())
        self.assertNotIn(self.env["GH_TOKEN"], result.stderr)
        self.assert_clean()

    def test_proxy_diagnostics_show_logs_without_launching_agent(self):
        for state in ("running 0 false", "exited 1 false"):
            with self.subTest(state=state):
                result = self.run_mahl(online=True, MAHL_PROXY_DIAGNOSTICS="1",
                                       GH_TOKEN="mahl-diagnostic", MAHL_TEST_PROXY_STATE=state)
                self.assertEqual(result.returncode, 0 if state.startswith("running") else 1,
                                 result.stderr)
                self.assertIn("synthetic proxy startup log", result.stderr)
                proxy = next(call for call in self.calls() if call[0] == "run")
                self.assertIn("MAHL_PROXY_DIAGNOSTICS=1", proxy)
                self.assertIn("Proxy diagnostic: ready is present", result.stderr)
                self.assertNotIn("create", [call[0] for call in self.calls()])
                self.assert_clean()

    def test_proxy_early_exit_reports_stage_and_cleans_up(self):
        for stage, message in (("resource-limits", "cgroup delegation"),
                               ("authentication", "credentials"),
                               ("mitmdump", "authentication addon and CA"),
                               ("relay", "socket relay"),
                               ("client-config", "client configuration"),
                               ("test-secret-not-for-container", None)):
            with self.subTest(stage=stage):
                result = self.run_mahl(online=True, MAHL_TEST_PROXY_STAGE=stage,
                                       MAHL_TEST_PROXY_STATE="exited 1 false")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("exited before becoming ready", result.stderr)
                self.assertNotIn("30 seconds", result.stderr)
                self.assertNotIn("test-secret", result.stderr)
                if message:
                    self.assertIn(message, result.stderr)
                self.assertNotIn("create", [call[0] for call in self.calls()])
                self.assert_clean()

    def test_proxy_oom_reports_memory_setting(self):
        result = self.run_mahl(online=True, MAHL_TEST_PROXY_STAGE="mitmdump",
                               MAHL_TEST_PROXY_STATE="exited 137 true")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("increase MAHL_PROXY_MEMORY", result.stderr)
        self.assertIn("exit code: 137", result.stderr)
        self.assert_clean()

    def test_proxy_still_running_at_deadline_reports_timeout_and_stage(self):
        sleep_tool = self.tools / "sleep"
        sleep_tool.write_text("#!/bin/sh\nexit 0\n")
        sleep_tool.chmod(0o755)
        result = self.run_mahl(online=True, MAHL_TEST_PROXY_STAGE="mitmdump")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("did not become ready within 30 seconds", result.stderr)
        self.assertIn("authentication addon and CA", result.stderr)
        self.assertNotIn("create", [call[0] for call in self.calls()])
        self.assert_clean()

    def test_proxy_inspection_failure_does_not_start_agent(self):
        result = self.run_mahl(online=True, MAHL_TEST_PROXY_INSPECT_FAIL="1")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Cannot inspect authentication proxy startup", result.stderr)
        self.assertNotIn("create", [call[0] for call in self.calls()])
        self.assert_clean()

    def volume_mounts(self, destination):
        return [
            call[i + 1] for call in self.calls() if call[0] == "create"
            for i, arg in enumerate(call)
            if arg == "--mount" and call[i + 1].startswith("type=volume,")
            and f",dst={destination}," in call[i + 1]
        ]

    def state_mounts(self):
        return self.volume_mounts("/home/agent/.freehand")

    def home_mounts(self):
        return self.volume_mounts("/home/agent")

    def test_home_is_reused_in_all_modes_and_not_removed(self):
        for mode in ("--offline", "--login", None):
            result = self.run_mahl(*([mode] if mode else []), online=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        mounts = self.home_mounts()
        workspace_hash = hashlib.sha256((str(self.workspace) + "\n").encode()).hexdigest()[:16]
        expected = f"type=volume,src=mahl-state-{workspace_hash}-home,dst=/home/agent,U=true"
        self.assertEqual(mounts, [expected] * 3)
        for call in self.calls():
            if call[0] == "create":
                tmpfs = [call[i + 1] for i, arg in enumerate(call) if arg == "--tmpfs"]
                self.assertFalse(any(arg.startswith("/home/agent:") for arg in tmpfs))
                self.assertIn("HOME=/home/agent", call)
            elif call[0] == "run":
                self.assertFalse(any(arg.startswith("type=volume,") for arg in call))
        self.assertNotIn("volume", [call[0] for call in self.calls()])
        self.assert_clean()

    def test_home_volume_override_is_agent_only(self):
        result = self.run_mahl(online=True, MAHL_HOME_VOLUME="my-mahl-home")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.home_mounts(), [
            "type=volume,src=my-mahl-home,dst=/home/agent,U=true"
        ])
        self.assertNotIn("my-mahl-home", self.state_mounts()[0])
        proxy = next(call for call in self.calls() if call[0] == "run")
        self.assertNotIn("my-mahl-home", " ".join(proxy))

    def test_volume_paths_and_mount_option_injection_are_rejected(self):
        for name in ("MAHL_HOME_VOLUME", "MAHL_STATE_VOLUME"):
            for value in ("/tmp/home", "../home", "home,dst=/work", "home\n"):
                with self.subTest(name=name, value=value):
                    result = self.run_mahl(**{name: value})
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(name, result.stderr)
                    self.assertFalse(self.log.exists())

    def test_home_and_state_cannot_use_the_same_volume(self):
        result = self.run_mahl(MAHL_HOME_VOLUME="same", MAHL_STATE_VOLUME="same")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("different volumes", result.stderr)
        self.assertFalse(self.log.exists())

    def test_freehand_state_is_reused_and_not_removed(self):
        for _ in range(2):
            result = self.run_mahl()
            self.assertEqual(result.returncode, 0, result.stderr)
        mounts = self.state_mounts()
        self.assertEqual(len(mounts), 2)
        self.assertEqual(mounts[0], mounts[1])
        self.assertTrue(mounts[0].startswith("type=volume,src=mahl-state-"))
        self.assertTrue(mounts[0].endswith("dst=/home/agent/.freehand,U=true"))
        self.assertNotIn("volume", [call[0] for call in self.calls()])
        self.assert_clean()

    def test_different_workspaces_have_separate_state(self):
        result = self.run_mahl()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.workspace = self.root / "other project"
        self.workspace.mkdir()
        result = self.run_mahl()
        self.assertEqual(result.returncode, 0, result.stderr)
        mounts = self.state_mounts()
        self.assertNotEqual(mounts[0], mounts[1])
        self.assertNotEqual(*self.home_mounts())

    def test_state_volume_override_is_agent_only(self):
        result = self.run_mahl(online=True, MAHL_STATE_VOLUME="my-mahl-state")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.state_mounts(), [
            "type=volume,src=my-mahl-state,dst=/home/agent/.freehand,U=true"
        ])
        self.assertEqual(self.home_mounts(), [
            "type=volume,src=my-mahl-state-home,dst=/home/agent,U=true"
        ])
        proxy = next(call for call in self.calls() if call[0] == "run")
        self.assertNotIn("my-mahl-state", " ".join(proxy))

    def test_invoking_uid_gid_apply_to_agent_proxy_and_home(self):
        result = self.run_mahl(online=True, MAHL_TEST_UID="12345", MAHL_TEST_GID="23456")
        self.assertEqual(result.returncode, 0, result.stderr)
        for call in self.calls():
            if call[0] not in ("run", "create"):
                continue
            with self.subTest(container=call[0]):
                self.assertEqual(call[call.index("--user") + 1], "12345:23456")
                self.assertEqual(call[call.index("--userns") + 1], "keep-id")
                if call[0] == "run":
                    self.assertTrue(any(
                        arg.startswith("/home/agent:rw,nosuid,nodev,mode=0700,U,size=") for arg in call
                    ))
                else:
                    self.assertTrue(self.home_mounts()[0].endswith("dst=/home/agent,U=true"))
                tmpfs_options = [call[i + 1] for i, arg in enumerate(call) if arg == "--tmpfs"]
                self.assertFalse(any("uid=" in arg or "gid=" in arg for arg in tmpfs_options))
                workspace_mounts = [arg for arg in call if "dst=/work" in arg]
                self.assertTrue(all("U=true" not in arg for arg in workspace_mounts))

    def assert_limits(self, call, memory, quota, pids, tmp, home):
        for flag, value in (
            ("--memory", memory), ("--memory-swap", memory),
            ("--cpu-period", 100000), ("--cpu-quota", quota), ("--pids-limit", pids),
        ):
            self.assertEqual(call[call.index(flag) + 1], str(value), flag)
            self.assertEqual(call.count(flag), 1, flag)
        self.assertEqual(call[call.index("--cgroupns") + 1], "private")
        self.assertIn(f"/tmp:rw,nosuid,nodev,mode=1777,size={tmp}", call)
        if home is None:
            self.assertFalse(any(arg.startswith("/home/agent:") for arg in call))
        else:
            self.assertIn(f"/home/agent:rw,nosuid,nodev,mode=0700,U,size={home}", call)
        self.assertIn(f"MAHL_EXPECT_MEMORY={memory}", call)
        self.assertIn(f"MAHL_EXPECT_CPU_QUOTA={quota}", call)
        self.assertIn(f"MAHL_EXPECT_PIDS={pids}", call)

    def test_default_resource_limits_for_both_roles(self):
        result = self.run_mahl(online=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        agent = next(call for call in self.calls() if call[0] == "create")
        proxy = next(call for call in self.calls() if call[0] == "run")
        self.assert_limits(agent, 8 * 1024**3, 400000, 512, 2 * 1024**3, None)
        self.assert_limits(proxy, 512 * 1024**2, 100000, 128, 128 * 1024**2, 64 * 1024**2)
        self.assert_clean()

    def test_login_and_offline_have_agent_resource_limits(self):
        for mode in ("--login", "--offline"):
            with self.subTest(mode=mode):
                result = self.run_mahl(mode, online=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                agent = next(call for call in reversed(self.calls()) if call[0] == "create")
                self.assert_limits(agent, 8 * 1024**3, 400000, 512, 2 * 1024**3, None)
                self.assertFalse(any(call[0] == "run" for call in self.calls()))
                self.assert_clean()

    def test_resource_overrides_are_role_specific_and_use_binary_units(self):
        result = self.run_mahl(
            online=True, MAHL_MEMORY="12G", MAHL_CPUS="2.125",
            MAHL_PIDS_LIMIT="321", MAHL_TMP_SIZE="4096k",
            MAHL_PROXY_MEMORY="256m", MAHL_PROXY_CPUS="0.25",
            MAHL_PROXY_PIDS_LIMIT="64", MAHL_PROXY_TMP_SIZE="32M",
            MAHL_PROXY_HOME_SIZE="16m",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        agent = next(call for call in self.calls() if call[0] == "create")
        proxy = next(call for call in self.calls() if call[0] == "run")
        self.assert_limits(agent, 12 * 1024**3, 212500, 321, 4096 * 1024, None)
        self.assert_limits(proxy, 256 * 1024**2, 25000, 64, 32 * 1024**2, 16 * 1024**2)
        self.assert_clean()

    def test_invalid_resources_are_rejected_before_podman_even_if_proxy_unused(self):
        invalid = {
            "MEMORY": ("", "0", "-1", "5m", "1.5g", "8gb", "8GiB", "9999999999g", " 8g", "8g\n"),
            "CPUS": ("", "0", "-1", "0.001", "1.0001", "10000", "nan", ".5", "01", "1e2"),
            "PIDS_LIMIT": ("", "0", "-1", "1.5", "001", "1000000000"),
            "TMP_SIZE": ("", "0", "-1", "1m,exec", "1m\n", "1t"),
            "HOME_SIZE": ("", "0", "1.5g", "1m,uid=0"),
        }
        for prefix in ("MAHL_", "MAHL_PROXY_"):
            for suffix, values in invalid.items():
                if prefix == "MAHL_" and suffix == "HOME_SIZE":
                    continue
                for value in values:
                    name = prefix + suffix
                    with self.subTest(name=name, value=value):
                        result = self.run_mahl(**{name: value})
                        self.assertEqual(result.returncode, 2, result.stderr)
                        self.assertIn(name, result.stderr)
                        self.assertFalse(self.log.exists())
                        self.assert_clean()

    def test_cpu_quota_minimum_and_decimal_padding(self):
        for cpus, quota in (("0.01", 1000), ("1.1", 110000), ("0.125", 12500), ("9999.999", 999999900)):
            with self.subTest(cpus=cpus):
                result = self.run_mahl(MAHL_CPUS=cpus)
                self.assertEqual(result.returncode, 0, result.stderr)
                agent = next(call for call in reversed(self.calls()) if call[0] == "create")
                self.assertEqual(agent[agent.index("--cpu-quota") + 1], str(quota))
                self.assert_clean()

    def test_unsupported_cgroups_fail_before_build_or_create(self):
        for controllers in ("v1 cpu memory pids", "v2 cpu pids", "v2 memory pids", "v2 cpu memory", ""):
            with self.subTest(controllers=controllers):
                result = self.run_mahl("--build", MAHL_TEST_CGROUPS=controllers)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Resource limits require", result.stderr)
                self.assertTrue(all(call[0] == "info" for call in self.calls()))
                self.assert_clean()

    def test_cgroup_inspection_error_fails_closed(self):
        result = self.run_mahl(MAHL_TEST_INFO_STATUS="125")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Cannot inspect cgroup support", result.stderr)
        self.assertEqual([call[0] for call in self.calls()], ["info"])
        self.assert_clean()

    def test_root_is_rejected(self):
        result = self.run_mahl(MAHL_TEST_UID="0", MAHL_TEST_GID="0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("without sudo", result.stderr)
        self.assertFalse(self.log.exists())

    def test_login_publishes_only_loopback_without_workspace_or_github_token(self):
        result = self.run_mahl("--login", online=True, GH_TOKEN="")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        create = next(call for call in calls if call[0] == "create")
        self.assertEqual(create[create.index("--publish") + 1], "127.0.0.1:1455:1456")
        self.assertEqual(create[create.index("--network") + 1], "slirp4netns:allow_host_loopback=false")
        self.assertEqual(create[create.index("--entrypoint") + 1], "python")
        self.assertEqual(create[-1], "/opt/mahl/login.py")
        self.assertNotIn("GH_TOKEN", create)
        self.assertFalse(any("type=bind" in arg for arg in create))
        self.assertNotIn("run", [call[0] for call in calls])
        self.assertEqual(len([call for call in calls if call[:2] == ["image", "exists"]]), 1)
        self.assert_clean()

    def test_login_and_normal_run_use_same_state_volume(self):
        result = self.run_mahl("--login", online=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_mahl()
        self.assertEqual(result.returncode, 0, result.stderr)
        mounts = self.state_mounts()
        self.assertEqual(mounts[0], mounts[1])

    def test_login_callback_port_override(self):
        result = self.run_mahl("--login", online=True, MAHL_LOGIN_PORT="21455")
        self.assertEqual(result.returncode, 0, result.stderr)
        create = next(call for call in self.calls() if call[0] == "create")
        self.assertIn("127.0.0.1:21455:21456", create)
        self.assertIn("MAHL_LOGIN_PORT=21455", create)

    def test_login_rejects_custom_commands_and_offline(self):
        for args in (("--login", "--", "bash"), ("--login", "--offline")):
            with self.subTest(args=args):
                result = self.run_mahl(*args, online=True)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
