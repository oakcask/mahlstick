"""Thin mitmproxy adapter. All service decisions live outside HTTPFlow."""

import os
from pathlib import Path

from mitmproxy import http

from mahl_auth.config import load_proxy_plan, read_secrets
from mahl_auth.engine import AuthEngine
from mahl_auth.model import AuthError, RequestView


class AuthAddon:
    def __init__(self, engine, ready_path=None):
        self.engine = engine
        self.ready_path = ready_path

    def running(self):
        self.engine.start()
        if self.ready_path:
            Path(self.ready_path).touch()

    def done(self):
        self.engine.close()

    def requestheaders(self, flow: http.HTTPFlow):
        request = flow.request
        view = RequestView(request.scheme, request.host, request.port, request.path, request.method)
        try:
            decision = self.engine.authenticate(view, flow.server_conn.address)
            if decision is not None:
                request.host_header = decision.authority
                for key in decision.patch.remove:
                    request.headers.pop(key, None)
                for key, value in decision.patch.headers:
                    request.headers[key] = value
        except AuthError:
            flow.response = http.Response.make(400, b"Authentication boundary rejected request\n")
        except Exception:
            # Provider failures must not print a flow, header patch, or secret.
            flow.response = http.Response.make(502, b"Authentication failed\n")


def from_environment():
    plan = load_proxy_plan(os.environ.get("MAHL_AUTH_PLAN"))
    credentials = read_secrets(plan, os.environ, consume=True)
    return AuthAddon(AuthEngine(plan, credentials), os.environ.pop("MAHL_AUTH_READY", None))
