"""Tests for nagios_xi.py against a local fake Nagios XI API (stdlib only)."""

import contextlib
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1] / "skills" / "nagios-xi-ops" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import nagios_xi  # noqa: E402

API = "/nagiosxi/api/v1/"
HOST = {"host_name": "web-01", "address": "192.0.2.1", "current_state": "0"}


class FakeAPI(http.server.BaseHTTPRequestHandler):
    def _reply(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        endpoint = urllib.parse.urlparse(self.path).path.removeprefix(API)
        self.server.seen.append((self.command, endpoint))
        body = self.server.routes.get(endpoint, {"error": "Unknown API endpoint."})
        if isinstance(body, list) and body and isinstance(body[0], tuple):
            body = body.pop(0)[0] if len(body) > 1 else body[0][0]
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_PUT = do_DELETE = _reply

    def log_message(self, *args):
        pass


def sequence(*bodies):
    """Serve these bodies one after another, repeating the last."""
    return [(b,) for b in bodies]


class APITestCase(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeAPI)
        self.server.seen = []
        self.server.routes = {
            "objects/hoststatus": {"recordcount": 1, "hoststatus": HOST},
            "config/host": [{"host_name": "web-01"}],
            "config/service": [{"service_description": "Disk C:"}],
            "config/hostgroup": [{"hostgroup_name": "web"}],
            "system/applyconfig": {"success": "sent", "command_id": 26},
        }
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        base = f"http://127.0.0.1:{self.server.server_port}/nagiosxi"
        env = {"NAGIOS_XI_URL": base, "NAGIOS_API_KEY": "secret-key", "no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"}
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.client = nagios_xi.NagiosXIClient(base, "secret-key", timeout=5)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "backups"

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = nagios_xi.main(list(argv))
        return code, out.getvalue(), err.getvalue()


class BackupTests(APITestCase):
    def test_backup_includes_services_and_hostgroups(self):
        code, _, _ = self.cli("backup", "--out-dir", str(self.out))
        self.assertEqual(code, 0)
        saved = {p.name.rsplit("_", 2)[0]: json.loads(p.read_text()) for p in self.out.iterdir()}
        self.assertEqual(set(saved), {"hoststatus", "config_hosts", "config_services", "config_hostgroups"})
        self.assertEqual(saved["config_services"], [{"service_description": "Disk C:"}])
        self.assertEqual(saved["config_hostgroups"], [{"hostgroup_name": "web"}])

    def test_backup_writes_nothing_when_one_endpoint_fails(self):
        self.server.routes["config/service"] = {"error": "Invalid API Key"}
        code, out, err = self.cli("backup", "--out-dir", str(self.out))
        self.assertEqual(code, 1)
        self.assertNotIn("Saved", out)
        self.assertIn("Invalid API Key", err)
        self.assertEqual(list(self.out.glob("*")), [])


class ErrorTests(APITestCase):
    def test_error_payload_with_http_200_fails(self):
        self.server.routes["objects/hoststatus"] = {"error": "Invalid API Key"}
        code, out, err = self.cli("hosts")
        self.assertEqual(code, 1)
        self.assertNotIn("Total", out)
        self.assertIn("Invalid API Key", err)
        self.assertNotIn("secret-key", err)

    def test_non_json_response_fails_cleanly(self):
        self.server.routes["system/status"] = b"<html>login</html>"
        code, _, err = self.cli("status")
        self.assertEqual(code, 1)
        self.assertIn("not JSON", err)

    def test_hosts_still_lists_a_single_host(self):
        code, out, _ = self.cli("hosts")
        self.assertEqual(code, 0)
        self.assertIn("Total: 1 | UP: 1", out)


class ApplyConfigTests(APITestCase):
    def apply(self, *command_states):
        self.server.routes["system/command/26"] = sequence(*command_states)
        return self.client.apply_config(poll_interval=0, max_polls=3)

    def test_success(self):
        result = self.apply([{"status_code": "2", "result_code": "0"}])
        self.assertEqual(result["command"]["result_code"], "0")

    def test_waits_while_command_is_still_running(self):
        # A queued command can already carry result_code 0.
        result = self.apply({"status_code": "0", "result_code": "0"}, {"status_code": "2", "result_code": "0"})
        self.assertEqual(result["command"]["status_code"], "2")

    def test_failed_apply_raises(self):
        with self.assertRaisesRegex(RuntimeError, "result_code=1.*bad parent"):
            self.apply({"status_code": "2", "result_code": "1", "result": "bad parent"})

    def test_timeout_raises(self):
        with self.assertRaisesRegex(RuntimeError, "not confirmed"):
            self.apply({"status_code": "1", "result_code": ""})

    def test_missing_command_id_raises(self):
        self.server.routes["system/applyconfig"] = {"success": "sent"}
        with self.assertRaisesRegex(RuntimeError, "command_id"):
            self.client.apply_config(poll_interval=0, max_polls=1)


if __name__ == "__main__":
    unittest.main()
