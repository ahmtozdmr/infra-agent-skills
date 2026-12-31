import contextlib
import io
import json
import socket
import sys
import threading
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "skills" / "nagios-xi-ops" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import nagios_xi
import probes


def make_client() -> nagios_xi.NagiosXIClient:
    return nagios_xi.NagiosXIClient("https://nagios.example.local/nagiosxi/", "key")


class TestNagiosClient(unittest.TestCase):
    def test_put_sends_its_values_in_the_url(self) -> None:
        with mock.patch.object(nagios_xi.urllib.request, "urlopen", return_value=io.BytesIO(b"{}")) as m_open:
            make_client().put("config/host/srv1", {"address": "192.0.2.10"})
        req = m_open.call_args.args[0]
        url = urllib.parse.urlsplit(req.full_url)
        self.assertEqual((req.get_method(), req.data), ("PUT", None))
        self.assertEqual(url.path, "/nagiosxi/api/v1/config/host/srv1")
        self.assertEqual(urllib.parse.parse_qs(url.query)["address"], ["192.0.2.10"])

    def test_normalize_list_accepts_one_item_many_items_and_none(self) -> None:
        one = {"host_name": "a"}
        self.assertEqual(nagios_xi.normalize_list({"hoststatus": one}, "hoststatus"), [one])
        self.assertEqual(nagios_xi.normalize_list({"hoststatus": [one, one]}, "hoststatus"), [one, one])
        self.assertEqual(nagios_xi.normalize_list({"hoststatuslist": {"hoststatus": one}}, "hoststatus"), [one])
        self.assertEqual(nagios_xi.normalize_list({"recordcount": 0}, "hoststatus"), [])

    def test_problem_filter_leaves_out_hosts_that_are_up(self) -> None:
        client = make_client()
        hosts = [{"host_name": "ok", "current_state": 0}, {"host_name": "bad", "current_state": 1, "output": ""}]
        out = io.StringIO()
        with mock.patch.object(client, "get", return_value={"hoststatus": hosts}), contextlib.redirect_stdout(out):
            nagios_xi.cmd_hosts(client, "problem", as_json=True)
        report = json.loads(out.getvalue())
        self.assertEqual([h["host_name"] for h in report["hosts"]], ["bad"])
        self.assertEqual((report["counts"]["UP"], report["counts"]["DOWN"]), (1, 1))

    def test_apply_config_waits_for_the_result(self) -> None:
        client = make_client()
        with mock.patch.object(client, "post", return_value={"command_id": 7}), mock.patch.object(
            client, "get", side_effect=[[{"result_code": ""}], [{"result_code": "0"}]]
        ) as m_get:
            result = client.apply_config(poll_interval=0)
        self.assertEqual(result["command"]["result_code"], "0")
        self.assertEqual(m_get.call_count, 2)


class TestProbes(unittest.TestCase):
    def test_snmp_get_sends_a_v2c_request_and_reads_the_text(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        seen: list[bytes] = []

        def answer() -> None:
            data, addr = server.recvfrom(4096)
            seen.append(data)
            server.sendto(b"\x30\x20\x04\x06public\x04\x0ePowerEdge R660", addr)

        thread = threading.Thread(target=answer)
        thread.start()
        try:
            got = probes.snmp_get("127.0.0.1", "1.3.6.1.4.1.674", port=server.getsockname()[1])
        finally:
            thread.join()
            server.close()
        self.assertIn("PowerEdge R660", got or "")
        # 674 takes two base-128 bytes in an object identifier.
        self.assertIn(b"\x06\x07\x2b\x06\x01\x04\x01\x85\x22\x05\x00", seen[0])

    def test_check_nt_query_format(self) -> None:
        server = socket.create_server(("127.0.0.1", 0))
        seen: list[bytes] = []

        def answer() -> None:
            conn, _ = server.accept()
            with conn:
                seen.append(conn.recv(1024))
                conn.sendall(b"100&500")

        thread = threading.Thread(target=answer)
        thread.start()
        try:
            got = probes.check_nt_query("127.0.0.1", "pw", "4", "C", port=server.getsockname()[1])
        finally:
            thread.join()
            server.close()
        self.assertEqual((got, seen[0]), ("100&500", b"pw&4&C\n"))


if __name__ == "__main__":
    unittest.main()
