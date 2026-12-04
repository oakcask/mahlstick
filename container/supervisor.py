"""Small foreground supervisor used under Podman's init."""

import os
from pathlib import Path
import signal
import subprocess
import time


def verify_resource_limits(root=Path("/sys/fs/cgroup")):
    """Fail before launching children if the wrapper's limits were not enforced."""
    names = ("MAHL_EXPECT_MEMORY", "MAHL_EXPECT_CPU_QUOTA", "MAHL_EXPECT_PIDS")
    if not any(name in os.environ for name in names):
        return  # Standalone image use, without the wrapper's enforcement contract.
    try:
        memory, quota, pids = (int(os.environ[name]) for name in names)
        actual_memory = int((root / "memory.max").read_text())
        actual_pids = int((root / "pids.max").read_text())
        actual_swap = int((root / "memory.swap.max").read_text())
        actual_quota, period = map(int, (root / "cpu.max").read_text().split())
        if not (0 < actual_memory <= memory and 0 < actual_pids <= pids
                and actual_swap == 0 and period > 0 and 0 < actual_quota * 100000 <= quota * period):
            raise ValueError("Limits exceed the requested bounds")
    except (OSError, KeyError, ValueError) as error:
        raise RuntimeError("Container resource limits are missing or not enforced; check cgroup delegation") from error


class Supervisor:
    def __init__(self):
        verify_resource_limits()
        self.children = []
        self.signal = None
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, self.on_signal)

    def on_signal(self, sig, _frame):
        self.signal = sig
        for child in self.children:
            if child.poll() is None:
                child.send_signal(sig)

    def start(self, args, **kwargs):
        child = subprocess.Popen(args, **kwargs)
        self.children.append(child)
        return child

    def check(self):
        if self.signal:
            raise SystemExit(128 + self.signal)
        if any(child.poll() is not None for child in self.children):
            raise RuntimeError("A required proxy process exited")

    def close(self):
        for child in reversed(self.children):
            if child.poll() is None:
                child.terminate()
        deadline = time.monotonic() + 3
        for child in reversed(self.children):
            try:
                child.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
