import contextlib
import io
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "skills" / "openvpn-ca-ops" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import openvpn_audit


class TestOpenVPNAudit(unittest.TestCase):
    def test_parses_real_openvpn_25_and_26_verify_errors(self) -> None:
        sample_log = "\n".join([
            "2026-12-31 10:01:00 198.51.100.10:50123 VERIFY ERROR: depth=0, error=certificate has expired: CN=alice, serial=1234",
            "2026-12-31 10:02:00 198.51.100.11:50124 VERIFY ERROR: depth=0, error=certificate revoked: C=US, O=Example, CN=bob",
            "2026-12-31 10:03:00 198.51.100.12:50125 VERIFY ERROR: depth=0, error=CRL has expired, subject=CN=charlie",
            "2026-12-31 10:04:00 198.51.100.13:50126 TLS Error: TLS key negotiation failed to occur within 60 seconds (check your network connectivity)",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "openvpn.log"
            p.write_text(sample_log, encoding="utf-8")
            res = openvpn_audit.parse_openvpn_log(p)

        self.assertEqual(res["failed_clients"]["alice"], {"certificate has expired": 1})
        self.assertEqual(res["failed_clients"]["bob"], {"certificate revoked": 1})
        self.assertEqual(res["failed_clients"]["charlie"], {"CRL has expired": 1})
        self.assertIn("198.51.100.13:50126", res["failed_peers"])

    def test_parses_status_v1_v2_v3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "v1.log"
            p1.write_text("Common Name,Real Address,Bytes Received\nclient-v1,198.51.100.2:1234,100\nROUTING TABLE\n", encoding="utf-8")
            p2 = Path(tmp) / "v2.log"
            p2.write_text("HEADER,CLIENT_LIST,Common Name\nCLIENT_LIST,client-v2,198.51.100.3:1234\n", encoding="utf-8")
            p3 = Path(tmp) / "v3.log"
            p3.write_text("HEADER\tCLIENT_LIST\tCommon Name\nCLIENT_LIST\tclient-v3\t198.51.100.4:1234\n", encoding="utf-8")

            self.assertEqual(openvpn_audit.parse_status_log(p1), ["client-v1"])
            self.assertEqual(openvpn_audit.parse_status_log(p2), ["client-v2"])
            self.assertEqual(openvpn_audit.parse_status_log(p3), ["client-v3"])

    def test_parses_easyrsa_index_statuses(self) -> None:
        index_txt = "\n".join([
            "V\t270115000000Z\t\t01\tunknown\t/CN=soon-expiring",
            "V\t261201000000Z\t\t02\tunknown\t/CN=already-expired",
            "R\t280101000000Z\t261215000000Z\t03\tunknown\t/CN=revoked-user",
        ])
        now = datetime(2026, 12, 31, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "index.txt"
            p.write_text(index_txt, encoding="utf-8")
            recs = openvpn_audit.parse_easyrsa_index(p, now=now)
        by_cn = {r["cn"]: r for r in recs}
        self.assertEqual(by_cn["soon-expiring"]["days_left"], 15)
        self.assertLess(by_cn["already-expired"]["days_left"], 0)
        self.assertEqual(by_cn["revoked-user"]["status"], "REVOKED")

    def test_names_with_spaces_and_turkish_letters_stay_whole(self) -> None:
        # Lines produced by OpenVPN 2.6.19 and `openssl ca`.
        log = "\n".join([
            "2026-12-31 18:20:45 127.0.0.1:1 VERIFY ERROR: depth=0, error=certificate has expired: C=TR, CN=Ahmet Demir, serial=3",
            "2026-12-31 18:20:45 127.0.0.1:2 VERIFY ERROR: depth=0, error=certificate revoked: C=TR, CN=Ahmet Kaya, serial=4",
            "2026-12-31 18:20:45 127.0.0.1:3 VERIFY ERROR: depth=0, error=certificate revoked: C=TR, CN=\u015eube \u00c7orlu, serial=5",
        ])
        index = "\n".join([
            "V\t350101000000Z\t\t03\tunknown\t/C=TR/CN=Ahmet Demir/emailAddress=a@example.com",
            "V\t350101000000Z\t\t05\tunknown\t/C=TR/CN=\\xC5\\x9Eube \\xC3\\x87orlu",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "openvpn.log"
            p.write_text(log, encoding="utf-8")
            i = Path(tmp) / "index.txt"
            i.write_text(index, encoding="utf-8")
            failed = openvpn_audit.parse_openvpn_log(p)["failed_clients"]
            records = openvpn_audit.parse_easyrsa_index(i)
        self.assertEqual(set(failed), {"Ahmet Demir", "Ahmet Kaya", "\u015eube \u00c7orlu"})
        self.assertEqual([r["cn"] for r in records], ["Ahmet Demir", "\u015eube \u00c7orlu"])

    def test_sessions_without_a_known_name_are_not_connected_clients(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "status.log"
            p.write_text("CLIENT_LIST,UNDEF,198.51.100.3:1\nCLIENT_LIST,ali,198.51.100.4:1\n", encoding="utf-8")
            self.assertEqual(openvpn_audit.parse_status_log(p), ["ali"])

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = openvpn_audit.main(list(argv))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_cli_fails_when_an_input_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            index = Path(tmp) / "index.txt"
            index.write_text("", encoding="utf-8")
            code, out, err = self.run_cli("--index", str(index), "--log", str(Path(tmp) / "missing.log"))
            self.assertNotEqual(code, 0)
            self.assertEqual(out, "")
            self.assertIn("missing.log", err)
            code, out, _ = self.run_cli("--index", str(index))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["certs_summary"]["total"], 0)

    def test_cli_fails_without_any_input(self) -> None:
        code, out, _ = self.run_cli()
        self.assertNotEqual(code, 0)
        self.assertEqual(out, "")


if __name__ == "__main__":
    unittest.main()
