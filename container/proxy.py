import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

from mahl_auth.config import load_proxy_plan, make_plan, read_secrets
from supervisor import Supervisor


def mitmdump_command(confdir, port=8080, plan=None):
    """Keep production and TLS tests on the same authentication/streaming settings."""
    plan = make_plan() if plan is None else plan
    return [
        "mitmdump", "--quiet", "--listen-host", "127.0.0.1", "--listen-port", str(port),
        "--set", f"confdir={confdir}", "--set", "connection_strategy=lazy",
        "--set", "flow_detail=0", "--set", "termlog_verbosity=error",
        "--set", "websocket=false", "--set", "rawtcp=false",
        "--set", "allow_hosts=" + plan.allow_hosts,
        # Authentication uses only headers. Never retain streamed request/response bodies.
        "--set", "stream_large_bodies=1m", "--set", "store_streamed_bodies=false",
        "-s", str(Path(__file__).with_name("auth_addon.py")),
    ]


def main(shared=Path("/run/mahl-proxy"), confdir=Path("/tmp/mitmproxy")):
    supervisor = Supervisor()
    try:
        plan = load_proxy_plan(os.environ.get("MAHL_AUTH_PLAN"))
        read_secrets(plan, os.environ)
        # Only mitmdump inherits the selected secrets, never the socket relay.
        proxy_env = dict(os.environ)
        for name in plan.secret_envs:
            os.environ.pop(name, None)
        confdir.mkdir(parents=True, exist_ok=True)
        auth_ready = confdir / "auth-ready"
        auth_ready.unlink(missing_ok=True)
        proxy_env["MAHL_AUTH_READY"] = str(auth_ready)
        supervisor.start(mitmdump_command(confdir, plan=plan), env=proxy_env, stdin=subprocess.DEVNULL)
        del proxy_env
        deadline = time.monotonic() + 20
        while True:
            supervisor.check()
            try:
                with socket.create_connection(("127.0.0.1", 8080), timeout=0.2):
                    pass
                if (confdir / "mitmproxy-ca-cert.pem").is_file() and auth_ready.is_file():
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError("Proxy startup timed out")
            time.sleep(0.1)
        # Only the public certificate is shared. The CA private key stays in tmpfs.
        shutil.copyfile(confdir / "mitmproxy-ca-cert.pem", shared / "ca.pem")
        supervisor.start([
            "socat", "UNIX-LISTEN:/run/mahl-proxy/proxy.sock,fork,mode=0600",
            "TCP:127.0.0.1:8080",
        ], stdin=subprocess.DEVNULL)
        while not (shared / "proxy.sock").is_socket():
            supervisor.check()
            if time.monotonic() > deadline:
                raise RuntimeError("Proxy relay startup timed out")
            time.sleep(0.05)
        # This plan is derived without secrets and contains no executable hooks.
        (shared / "client.json").write_text(json.dumps(plan.client.as_dict()) + "\n")
        (shared / "ready").touch()
        while True:
            supervisor.check()
            time.sleep(0.1)
    finally:
        supervisor.close()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Do not expose request details, environment, or credentials in errors.
        print("Authentication proxy failed; stopping.", file=sys.stderr)
        sys.exit(1)
