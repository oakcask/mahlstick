"""Runtime metadata must never include requests or raw exception messages."""

import importlib.util
import io
import json
import logging
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "mahl_connection_log", Path(__file__).resolve().parents[1] / "container" / "connection_log.py"
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ConnectionLogTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        self.stderr = patch.object(module.sys, "stderr", self.output)
        self.stderr.start()
        self.addCleanup(self.stderr.stop)
        self.addon = module.ConnectionLog()
        self.addon.running()
        self.addCleanup(self.addon.done)
        self.client = SimpleNamespace(id="client-1", peername=("127.0.0.1", 32100),
                                      timestamp_start=10, error=None)
        self.server = SimpleNamespace(id="server-1", address=("api.example.com", 443),
                                      peername=("192.0.2.1", 443), timestamp_start=11,
                                      error="Connection reset by peer: secret-token")
        self.data = SimpleNamespace(client=self.client, server=self.server)

    def events(self):
        return [json.loads(line) for line in self.output.getvalue().splitlines()]

    def test_connection_lifecycle_correlates_ids_and_duration(self):
        self.addon.client_connected(self.client)
        self.addon.server_connect(self.data)
        self.addon.server_connected(self.data)
        with patch.object(module.time, "time", return_value=15):
            self.addon.server_disconnected(self.data)
            self.addon.client_disconnected(self.client)
        server, client = self.events()[-2:]
        self.assertEqual(server["client_id"], client["client_id"])
        self.assertEqual(server["server_id"], "server-1")
        self.assertEqual(server["duration_seconds"], 4)
        self.assertEqual(client["duration_seconds"], 5)
        self.assertEqual(server["error"], "connection_reset")
        self.assertNotIn("secret-token", self.output.getvalue())
        self.assertFalse(self.addon.clients)

    def test_timeout_log_is_translated_without_raw_message(self):
        self.addon.client_connected(self.client)
        self.addon.logger.info("Closing connection due to inactivity: secret-token",
                               extra={"client": self.client.peername})
        self.addon.logger.info("raw request: secret-token")
        self.assertEqual(self.events()[-1], {"component": "mahl-proxy",
                         "event": "inactivity_timeout", "client_id": "client-1"})
        self.assertNotIn("secret-token", self.output.getvalue())

    def test_errors_omit_requests_and_raw_details(self):
        flow = SimpleNamespace(id="flow-1", client_conn=self.client, server_conn=self.server,
                               error=SimpleNamespace(msg="unexpected EOF secret-token"),
                               request=SimpleNamespace(url="https://example.com/secret-token"))
        self.addon.error(flow)
        self.addon.server_connect_error(self.data)
        tls = SimpleNamespace(context=self.data, conn=self.server)
        self.addon.tls_failed_client(tls)
        self.addon.tls_failed_server(tls)
        self.assertEqual(self.events()[1]["error"], "unexpected_eof")
        self.assertNotIn("secret-token", self.output.getvalue())

    def test_done_restores_logger(self):
        previous = self.addon.previous_level
        self.addon.done()
        self.assertNotIn(self.addon, self.addon.logger.handlers)
        self.assertEqual(self.addon.logger.level, previous)
