import contextlib
import io
import os
import re
import ssl
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "skills" / "dell-ome-idrac-ops" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import audit_disks
import collect_tsr
import ome_client


class FakeResponse(io.BytesIO):
    def __init__(self, status: int, headers: dict[str, str], body: bytes = b"") -> None:
        super().__init__(body)
        self.status = status
        self.headers = Message()
        for key, value in headers.items():
            self.headers[key] = value


class TestCollectTSR(unittest.TestCase):
    def collect(self, tmp: str, *responses: FakeResponse) -> tuple[Path, list[str]]:
        opener = mock.Mock()
        opener.open.side_effect = responses
        with mock.patch.object(collect_tsr.urllib.request, "build_opener", return_value=opener), \
                contextlib.redirect_stdout(io.StringIO()):
            path = collect_tsr.collect_tsr("192.0.2.10", "root", "secret", Path(tmp), poll_interval=0)
        return path, [call.args[0].full_url for call in opener.open.call_args_list]

    def started(self) -> FakeResponse:
        return FakeResponse(202, {"Location": "/redfish/v1/TaskService/Tasks/JID_1"})

    def archive(self, body: bytes) -> FakeResponse:
        return FakeResponse(200, {"Content-Type": "application/zip"}, body)

    def test_second_collection_does_not_overwrite_the_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first, _ = self.collect(tmp, self.started(), self.archive(b"first"))
            second, _ = self.collect(tmp, self.started(), self.archive(b"second"))
            self.assertNotEqual(first, second)
            self.assertEqual(first.read_bytes(), b"first")
            self.assertEqual(second.read_bytes(), b"second")
            self.assertRegex(first.name, re.compile(r"^192\.0\.2\.10_TSR_\d{8}_\d{6}\.zip$"))

    def test_credentials_only_go_to_the_requested_idrac(self) -> None:
        redirect = FakeResponse(200, {"Location": "https://other.example.net/dl/tsr.zip?x=1"})
        with tempfile.TemporaryDirectory() as tmp:
            _, urls = self.collect(tmp, self.started(), redirect, self.archive(b"zip"))
        self.assertEqual(urls[-1], "https://192.0.2.10/dl/tsr.zip?x=1")
        self.assertTrue(all(u.startswith("https://192.0.2.10/") for u in urls))


class TestIDRACCertificateCheck(unittest.TestCase):
    def context(self, value: str | None) -> ssl.SSLContext:
        env = {} if value is None else {"IDRAC_VERIFY_SSL": value}
        with mock.patch.dict(os.environ, env):
            if value is None:
                os.environ.pop("IDRAC_VERIFY_SSL", None)
            return ome_client.idrac_ssl_context()

    def test_can_be_turned_on(self) -> None:
        ctx = self.context("true")
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_stays_off_by_default_for_self_signed_idracs(self) -> None:
        self.assertEqual(self.context(None).verify_mode, ssl.CERT_NONE)
        self.assertEqual(self.context("false").verify_mode, ssl.CERT_NONE)

    def test_both_scripts_use_it(self) -> None:
        marker = ssl.create_default_context()
        seen = []
        with mock.patch.object(audit_disks, "idrac_ssl_context", return_value=marker):
            audit_disks.audit_host("192.0.2.10", "root", "x", fetcher=lambda ip, path, auth, ctx, t: seen.append(ctx) or {})
        self.assertEqual(seen, [marker])
        with mock.patch.object(collect_tsr, "idrac_ssl_context", side_effect=RuntimeError("used")):
            with self.assertRaisesRegex(RuntimeError, "used"):
                collect_tsr.collect_tsr("192.0.2.10", "root", "x", Path("unused"))


class TestOMENextLink(unittest.TestCase):
    def test_token_is_not_sent_to_another_host(self) -> None:
        client = ome_client.OMEClient("https://ome.example.local", "u", "p")
        client.token = "token"
        pages = [
            FakeResponse(200, {}, b'{"value": [1], "@odata.nextLink": "https://other.example.net/api/Devices?$skip=1"}'),
            FakeResponse(200, {}, b'{"value": [2]}'),
        ]
        with mock.patch.object(ome_client.urllib.request, "urlopen", side_effect=pages) as m_open:
            self.assertEqual(client.get_paginated("/api/Devices", fetch_all=True), [1, 2])
        self.assertEqual(m_open.call_args.args[0].full_url, "https://ome.example.local/api/Devices?$skip=1")


if __name__ == "__main__":
    unittest.main()
