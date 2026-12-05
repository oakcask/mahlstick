"""Real curl/http.client -> production proxy settings -> local TLS fixture; fake token only."""

import base64
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

try:
    from mitmproxy import certs
except ImportError:
    certs = None

CONTAINER = Path(__file__).resolve().parents[1] / "container"
sys.path.insert(0, str(CONTAINER))
spec = importlib.util.spec_from_file_location("mahl_proxy", CONTAINER / "proxy.py")
from mahl_auth.config import make_plan
mahl_proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mahl_proxy)
sys.path.remove(str(CONTAINER))


class ProxyConfigurationTests(unittest.TestCase):
    def test_streaming_settings_are_explicit(self):
        command = mahl_proxy.mitmdump_command(Path("/tmp/example"))
        self.assertIn("stream_large_bodies=1m", command)
        self.assertIn("store_streamed_bodies=false", command)
        self.assertNotIn("ssl_insecure=true", command)
        self.assertFalse(any(arg.startswith("body_size_limit=") for arg in command))


@unittest.skipIf(certs is None, "Requires mitmproxy")
class ProxyBuildContextTests(unittest.TestCase):
    def test_auth_addon_initializes_from_built_context(self):
        # Image COPY preserves epoch-zero archive timestamps. Exercise the
        # production runner to ensure authentication loads without a watcher.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = subprocess.run(
                ["bash", str(CONTAINER.parent / "bin" / "mahl-build-context"), str(CONTAINER.parent)],
                check=True, capture_output=True, timeout=10,
            ).stdout
            subprocess.run(["tar", "--extract", "--file=-", "--directory", str(root)],
                           input=context, check=True, capture_output=True, timeout=10)
            for name in ("auth_addon.py", "auth_proxy.py"):
                self.assertEqual((root / "container" / name).stat().st_mtime, 0)
            config = root / "plan.json"
            config.write_text(json.dumps(make_plan().config))
            ready = root / "auth-ready"
            confdir = root / "ca"
            with socket.socket() as reserved:
                reserved.bind(("127.0.0.1", 0))
                port = reserved.getsockname()[1]
            command = mahl_proxy.mitmdump_command(confdir, port)
            command[1] = str(root / "container" / "auth_proxy.py")
            with (root / "startup.log").open("wb") as log:
                child = subprocess.Popen(command, env=dict(
                    os.environ, GH_TOKEN="mahl-diagnostic", MAHL_AUTH_PLAN=str(config),
                    MAHL_AUTH_READY=str(ready),
                ), stdout=log, stderr=log, stdin=subprocess.DEVNULL)
                try:
                    deadline = time.monotonic() + 5
                    while not ready.is_file() and time.monotonic() < deadline:
                        self.assertIsNone(child.poll(), "mitmdump exited before addon initialization")
                        time.sleep(0.05)
                    self.assertTrue(ready.is_file(), "Authentication addon from build archive never initialized")
                    self.assertTrue((confdir / "mitmproxy-ca-cert.pem").is_file())
                finally:
                    child.terminate()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()


@unittest.skipIf(certs is None or shutil.which("curl") is None,
                 "Requires mitmproxy and curl")
class ProxyTLSTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        certs.CertStore.from_store(self.root, "upstream", 2048)
        self.release_download = threading.Event()
        self.upload_started = threading.Event()
        self.first = b"a" * (2 * 1024**2)  # Exceeds the production 1 MiB threshold.
        self.last = b"b" * 65536
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def send_json(self, data):
                body = json.dumps(data).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "https://other.invalid/final")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path.startswith("/download"):
                    chunked = self.path.endswith("-chunked")
                    self.send_response(200)
                    if chunked:
                        self.send_header("Transfer-Encoding", "chunked")
                    else:
                        self.send_header("Content-Length", str(len(fixture.first) + len(fixture.last)))
                    self.end_headers()
                    try:
                        self.write_part(fixture.first, chunked)
                        if not fixture.release_download.wait(10):
                            return
                        self.write_part(fixture.last, chunked)
                        if chunked:
                            self.wfile.write(b"0\r\n\r\n")
                    except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                        pass  # A failed test may already have closed the client.
                else:
                    self.send_json({"authorization": self.headers.get("Authorization"),
                                    "private_token": self.headers.get("PRIVATE-TOKEN")})

            def write_part(self, body, chunked):
                if chunked:
                    self.wfile.write(f"{len(body):x}\r\n".encode())
                self.wfile.write(body)
                if chunked:
                    self.wfile.write(b"\r\n")
                self.wfile.flush()

            def do_POST(self):
                # Read incrementally, signaling before the client sends its final part.
                count = 0
                self.connection.settimeout(10)

                def consume(size):
                    nonlocal count
                    while size:
                        body = self.rfile.read(min(size, 65536))
                        if not body:
                            raise EOFError("Truncated test upload")
                        count += len(body)
                        size -= len(body)
                        fixture.upload_started.set()

                try:
                    if self.headers.get("Transfer-Encoding") == "chunked":
                        while True:
                            size = int(self.rfile.readline().strip(), 16)
                            if not size:
                                self.rfile.readline()
                                break
                            consume(size)
                            if self.rfile.read(2) != b"\r\n":
                                raise ValueError("Invalid test chunk")
                    else:
                        consume(int(self.headers["Content-Length"]))
                    self.send_json({"authorization": self.headers.get("Authorization"), "bytes": count})
                except (OSError, EOFError, ValueError):
                    self.close_connection = True

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / "upstream-ca.pem")
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)
        # Route after the production requestheaders authentication check, but before
        # reading a streamed upload. Only this test uses a self-signed local upstream.
        route = self.root / "route.py"
        route.write_text(
            "import sys\n"
            "from mitmproxy.tools import cmdline\n"
            "from mitmproxy.tools.main import run\n"
            "from auth_proxy import AuthProxy\n"
            "class Route:\n"
            "    def requestheaders(self, flow):\n"
            "        flow.request.host = '127.0.0.1'\n"
            f"        flow.request.port = {self.server.server_port}\n"
            "class FixtureProxy(AuthProxy):\n"
            "    def __init__(self, options):\n"
            "        super().__init__(options)\n"
            "        self.addons.add(Route())\n"
            "run(FixtureProxy, cmdline.mitmdump, sys.argv[1:])\n"
        )
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            self.port = reserved.getsockname()[1]
        self.plan = make_plan({"auth": {"github": {"provider": "github"}, "lab": {"provider": "gitlab"}}})
        config = self.root / "plan.json"
        config.write_text(json.dumps(self.plan.config))
        self.auth_ready = self.root / "auth-ready"
        command = mahl_proxy.mitmdump_command(self.root / "proxy", self.port, self.plan)
        if self._testMethodName == "test_unintercepted_tunnel_inactivity_is_logged":
            command += ["--set", "tcp_timeout=1"]
        command[1] = str(route)
        # Include the redirect fixture in interception so its headers can be inspected.
        command += [
            "--set", r"allow_hosts=^(api\.github\.com|github\.com|gitlab\.com|other\.invalid):443$",
            "--set", "upstream_cert=false", "--set", "ssl_insecure=true",
        ]
        self.log = (self.root / "proxy.log").open("wb")
        self.addCleanup(self.log.close)
        self.proxy = subprocess.Popen(command, env=dict(
            os.environ, GH_TOKEN="synthetic-test-token", GITLAB_TOKEN="synthetic-lab-token",
            MAHL_AUTH_PLAN=str(config), MAHL_AUTH_READY=str(self.auth_ready), PYTHONPATH=str(CONTAINER),
        ), stdout=self.log, stderr=self.log)
        self.addCleanup(self.close_proxy)
        self.ca = self.root / "proxy" / "mitmproxy-ca-cert.pem"
        deadline = time.monotonic() + 10
        while True:
            if self.proxy.poll() is not None:
                self.fail("Test proxy exited before becoming ready")
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.1):
                    if self.ca.is_file() and self.auth_ready.is_file():
                        break
            except OSError:
                pass
            if time.monotonic() > deadline:
                self.fail("Test proxy startup timed out")
            time.sleep(0.05)

    def close_server(self):
        self.release_download.set()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def close_proxy(self):
        self.release_download.set()
        self.proxy.terminate()
        try:
            self.proxy.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proxy.kill()
            self.proxy.wait()
        self.log.flush()
        self.assertNotIn("synthetic-test-token", (self.root / "proxy.log").read_text())
        self.assertNotIn("synthetic-lab-token", (self.root / "proxy.log").read_text())

    def curl_command(self, url):
        return [
            "curl", "--silent", "--show-error", "--fail", "--location", "--no-buffer",
            "--noproxy", "", "--proxy", f"http://127.0.0.1:{self.port}",
            "--cacert", str(self.ca), url,
        ]

    def curl_auth(self, url):
        result = subprocess.run(self.curl_command(url), text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["authorization"]

    def test_unintercepted_tunnel_inactivity_is_logged(self):
        # FreeHand's API traffic is outside allow_hosts and uses this tunnel path.
        client = http.client.HTTPSConnection(
            "127.0.0.1", self.port, context=ssl._create_unverified_context(), timeout=5,
        )
        self.addCleanup(client.close)
        client.set_tunnel("127.0.0.1", self.server.server_port)
        client.request("GET", "/?private-query", headers={"Authorization": "private-header"})
        response = client.getresponse()
        self.assertEqual(response.status, 200)
        response.read()
        self.assertEqual(client.sock.recv(1), b"")
        deadline = time.monotonic() + 5
        while True:
            events = [json.loads(line) for line in (self.root / "proxy.log").read_text().splitlines()
                      if line.startswith('{"component": "mahl-proxy"')]
            if any(event["event"] == "client_disconnected" for event in events):
                break
            self.assertLess(time.monotonic(), deadline, "Missing tunnel disconnect event")
            time.sleep(0.05)
        timeout = next(event for event in events if event["event"] == "inactivity_timeout")
        connected = next(event for event in events if event["event"] == "server_connected")
        self.assertEqual(timeout["client_id"], connected["client_id"])
        self.assertIn("server_disconnected", [event["event"] for event in events])
        log = (self.root / "proxy.log").read_text()
        self.assertNotIn("private-query", log)
        self.assertNotIn("private-header", log)

    def test_curl_trust_auth_and_redirect(self):
        self.assertEqual(self.curl_auth("https://api.github.com/user"), "Bearer synthetic-test-token")
        self.assertEqual(
            self.curl_auth("https://github.com/owner/repo.git/info/refs?service=git-upload-pack"),
            "Basic " + base64.b64encode(b"x-access-token:synthetic-test-token").decode(),
        )
        self.assertIsNone(self.curl_auth("https://api.github.com/redirect"))
        self.assertNotIn("PRIVATE KEY", self.ca.read_text())

    def test_gitlab_api_git_and_nonmatching_paths(self):
        command = self.curl_command("https://gitlab.com/api/v4/user")
        command += ["--header", "Authorization: Bearer placeholder", "--header", "PRIVATE-TOKEN: placeholder"]
        result = subprocess.run(command, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        body = json.loads(result.stdout)
        self.assertEqual(body["private_token"], "synthetic-lab-token")
        self.assertIsNone(body["authorization"])
        self.assertEqual(
            self.curl_auth("https://gitlab.com/group/subgroup/repo.git/info/refs?service=git-upload-pack"),
            "Basic " + base64.b64encode(b"oauth2:synthetic-lab-token").decode(),
        )
        result = subprocess.run(self.curl_command("https://gitlab.com/login"),
                                text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"authorization": None, "private_token": None})

    def check_download(self, chunked):
        url = "https://api.github.com/download" + ("-chunked" if chunked else "")
        client = subprocess.Popen(self.curl_command(url), stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        try:
            # The upstream withholds its tail until we have received a byte: a fully
            # buffering proxy cannot pass this test, regardless of machine speed.
            readable, _, _ = select.select([client.stdout], [], [], 5)
            self.assertTrue(readable, "No response body arrived before upstream completion")
            first_byte = client.stdout.read(1)
            self.assertEqual(first_byte, b"a")
            self.release_download.set()
            body, stderr = client.communicate(timeout=10)
            self.assertEqual(client.returncode, 0, stderr.decode())
            self.assertEqual(first_byte + body, self.first + self.last)
        finally:
            self.release_download.set()
            if client.poll() is None:
                client.kill()
            client.communicate()

    def test_content_length_download_streams_before_completion(self):
        self.check_download(chunked=False)

    def test_chunked_download_streams_before_completion(self):
        self.check_download(chunked=True)

    def check_upload(self, chunked):
        context = ssl.create_default_context(cafile=str(self.ca))
        client = http.client.HTTPSConnection("127.0.0.1", self.port, context=context, timeout=10)
        client.set_tunnel("api.github.com", 443)
        try:
            client.putrequest("POST", "/upload")
            if chunked:
                client.putheader("Transfer-Encoding", "chunked")
            else:
                client.putheader("Content-Length", str(len(self.first) + len(self.last)))
            client.endheaders()

            def send(body):
                if chunked:
                    client.send(f"{len(body):x}\r\n".encode())
                client.send(body)
                if chunked:
                    client.send(b"\r\n")

            send(self.first)
            self.assertTrue(self.upload_started.wait(5), "Upstream received nothing before upload completion")
            send(self.last)
            if chunked:
                client.send(b"0\r\n\r\n")
            response = client.getresponse()
            self.assertEqual(response.status, 200)
            body = json.loads(response.read())
            self.assertEqual(body["bytes"], len(self.first) + len(self.last))
            self.assertEqual(body["authorization"], "Bearer synthetic-test-token")
        finally:
            client.close()

    def test_content_length_upload_streams_before_completion(self):
        self.check_upload(chunked=False)

    def test_chunked_upload_streams_before_completion(self):
        self.check_upload(chunked=True)


if __name__ == "__main__":
    unittest.main()
