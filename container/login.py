"""Login without the workspace or sandbox-written configuration, forwarding only the callback."""

import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time

from supervisor import Supervisor


def copy_private(source, destination):
    """Copy a regular credential file atomically; never follow a source/destination symlink."""
    try:
        source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    with os.fdopen(source_fd, "rb") as reader:
        if not stat.S_ISREG(os.fstat(reader.fileno()).st_mode):
            raise ValueError("Credential source is not a regular file")
        fd, temporary = tempfile.mkstemp(dir=destination.parent, prefix=".login-")
        try:
            with os.fdopen(fd, "wb") as writer:
                writer.write(reader.read())
                writer.flush()
                os.fsync(writer.fileno())
            os.replace(temporary, destination)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)


def main():
    port = int(os.environ.get("MAHL_LOGIN_PORT", "1455"))
    if not 1024 <= port <= 65534:
        raise ValueError("Invalid callback port")
    persistent = Path(os.environ["FREEHAND_HOME"])
    supervisor = Supervisor()
    try:
        with tempfile.TemporaryDirectory(prefix="mahl-login-") as directory:
            fresh = Path(directory)
            # Preserve accounts/API keys and the installation ID, but never read config or hooks.
            for name in ("auth.json", "host_id"):
                copy_private(persistent / name, fresh / name)
            environment = dict(os.environ, FREEHAND_HOME=str(fresh))
            supervisor.start([
                "socat", f"TCP-LISTEN:{port + 1},bind=0.0.0.0,reuseaddr,fork",
                f"TCP:127.0.0.1:{port}",
            ], stdin=subprocess.DEVNULL)
            deadline = time.monotonic() + 5
            while True:
                supervisor.check()
                try:
                    with socket.create_connection(("127.0.0.1", port + 1), timeout=0.2):
                        break
                except OSError:
                    if time.monotonic() > deadline:
                        raise RuntimeError("Callback relay startup timed out")
                    time.sleep(0.05)
            print(f"Open the login URL below in your host browser (callback: 127.0.0.1:{port}).", flush=True)
            command = supervisor.start([
                "freehand", "login", "--no-browser", "--port", str(port),
            ], env=environment)
            while command.poll() is None:
                if supervisor.signal:
                    return 128 + supervisor.signal
                if supervisor.children[0].poll() is not None:
                    raise RuntimeError("Callback relay exited")
                time.sleep(0.05)
            if command.returncode != 0:
                return command.returncode if command.returncode > 0 else 128 - command.returncode
            if not (fresh / "auth.json").is_file():
                raise RuntimeError("Login completed without credentials")
            for name in ("auth.json", "host_id"):
                copy_private(fresh / name, persistent / name)
            print("Login saved to the workspace's FreeHand volume.", flush=True)
            return 0
    finally:
        supervisor.close()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:
        print("FreeHand login failed.", file=sys.stderr)
        sys.exit(1)
