"""Connection metadata for podman logs, without request data or raw errors."""

import json
import logging
import sys
import time


def emit(event, **fields):
    print(json.dumps({"component": "mahl-proxy", "event": event, **fields}),
          file=sys.stderr, flush=True)


def error_kind(message):
    """Return only fixed labels; exception messages can contain credentials/URLs."""
    message = (message or "").lower()
    for fragment, kind in (("reset", "connection_reset"), ("timed out", "timeout"),
                           ("timeout", "timeout"), ("refused", "connection_refused"),
                           ("closed", "connection_closed"), ("eof", "unexpected_eof")):
        if fragment in message:
            return kind
    return "other" if message else None


class ConnectionLog(logging.Handler):
    """Hooks include unintercepted CONNECT tunnels used by FreeHand's API calls."""

    def __init__(self):
        super().__init__(logging.INFO)
        self.name = "connection_log"
        self.clients = {}
        self.logger = logging.getLogger("mitmproxy.proxy.server")
        self.previous_level = None

    def running(self):
        # mitmproxy 12.3.1 exposes inactivity closure only through its logger.
        # Keep termlog at error level and translate only this known message.
        self.previous_level = self.logger.level
        self.logger.setLevel(logging.INFO)
        self.logger.addHandler(self)
        emit("ready")

    def done(self):
        self.logger.removeHandler(self)
        if self.previous_level is not None:
            self.logger.setLevel(self.previous_level)
        emit("stopped")

    def emit(self, record):
        if isinstance(record.msg, str) and record.msg.startswith("Closing connection due to inactivity:"):
            client_id = self.clients.get(getattr(record, "client", None))
            emit("inactivity_timeout", client_id=client_id)

    def client_connected(self, client):
        self.clients[client.peername] = client.id
        emit("client_connected", client_id=client.id, peer=client.peername)

    def client_disconnected(self, client):
        emit("client_disconnected", client_id=client.id,
             duration_seconds=round(time.time() - client.timestamp_start, 3),
             error=error_kind(client.error))
        self.clients.pop(client.peername, None)

    def server_event(self, event, data):
        server = data.server
        fields = {"client_id": data.client.id, "server_id": server.id,
                  "destination": server.address, "peer": server.peername,
                  "error": error_kind(server.error)}
        if server.timestamp_start is not None:
            fields["duration_seconds"] = round(time.time() - server.timestamp_start, 3)
        emit(event, **fields)

    def server_connect(self, data):
        self.server_event("server_connect", data)

    def server_connected(self, data):
        self.server_event("server_connected", data)

    def server_disconnected(self, data):
        # A disconnect alone does not prove who initiated it or whether it was a reset.
        self.server_event("server_disconnected", data)

    def server_connect_error(self, data):
        self.server_event("server_connect_error", data)

    def error(self, flow):
        emit("http_error", client_id=flow.client_conn.id, server_id=flow.server_conn.id,
             flow_id=flow.id, error=error_kind(flow.error.msg if flow.error else None))

    def tls_failed_client(self, data):
        emit("tls_failed_client", client_id=data.context.client.id,
             error=error_kind(data.conn.error))

    def tls_failed_server(self, data):
        emit("tls_failed_server", client_id=data.context.client.id,
             server_id=data.context.server.id, error=error_kind(data.conn.error))
