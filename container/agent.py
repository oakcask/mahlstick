import os
from pathlib import Path
import socket
import subprocess
import sys
import time

from mahl_auth.client import apply_client, load_client
from supervisor import Supervisor


def main():
    supervisor = Supervisor()
    try:
        if Path("/run/mahl-proxy/ready").exists():
            bundle = Path.home() / "ca-bundle.pem"
            bundle.write_bytes(Path("/etc/ssl/certs/ca-certificates.crt").read_bytes()
                               + Path("/run/mahl-proxy/ca.pem").read_bytes())
            os.environ.update({
                "HTTPS_PROXY": "http://127.0.0.1:8080",
                "HTTP_PROXY": "http://127.0.0.1:8080",
                "https_proxy": "http://127.0.0.1:8080",
                "http_proxy": "http://127.0.0.1:8080",
                "NO_PROXY": "localhost,127.0.0.1,::1",
                "no_proxy": "localhost,127.0.0.1,::1",
                "SSL_CERT_FILE": str(bundle), "REQUESTS_CA_BUNDLE": str(bundle),
                "CURL_CA_BUNDLE": str(bundle), "GIT_SSL_CAINFO": str(bundle),
                "NODE_EXTRA_CA_CERTS": str(bundle),
            })
            apply_client(load_client(Path("/run/mahl-proxy/client.json")), os.environ)
            supervisor.start([
                "socat", "TCP-LISTEN:8080,bind=127.0.0.1,reuseaddr,fork",
                "UNIX-CONNECT:/run/mahl-proxy/proxy.sock",
            ], stdin=subprocess.DEVNULL)
            deadline = time.monotonic() + 5
            while True:
                supervisor.check()
                try:
                    with socket.create_connection(("127.0.0.1", 8080), timeout=0.2):
                        break
                except OSError:
                    if time.monotonic() > deadline:
                        raise RuntimeError("Agent proxy relay startup timed out")
                    time.sleep(0.05)
        command = supervisor.start(sys.argv[1:] or ["freehand"])
        while command.poll() is None:
            if supervisor.signal:
                return 128 + supervisor.signal
            # Fail closed if the relay dies while the agent is running.
            if any(child.poll() is not None for child in supervisor.children[:-1]):
                raise RuntimeError("Agent proxy relay exited")
            time.sleep(0.05)
        return command.returncode if command.returncode >= 0 else 128 - command.returncode
    finally:
        supervisor.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"Agent startup failed: {error}", file=sys.stderr)
        sys.exit(1)
