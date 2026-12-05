"""Run mitmdump with authentication registered before its lifecycle starts."""

import sys

from mitmproxy.tools import cmdline
from mitmproxy.tools.dump import DumpMaster
from mitmproxy.tools.main import run

from auth_addon import from_environment
from connection_log import ConnectionLog


class AuthProxy(DumpMaster):
    def __init__(self, options):
        super().__init__(options)
        # Image files are immutable: register directly instead of using the
        # script watcher, whose initial load depends on a positive file mtime.
        self.addons.add(from_environment())
        self.addons.add(ConnectionLog())


if __name__ == "__main__":
    # Reuse mitmdump's option parsing, signal handling, and shutdown lifecycle.
    run(AuthProxy, cmdline.mitmdump, sys.argv[1:])
