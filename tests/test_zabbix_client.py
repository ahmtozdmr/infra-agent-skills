import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "skills" / "zabbix-multi-ops" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import zabbix_client


class TestZabbixClient(unittest.TestCase):
    def test_backup_snapshot_exports_all_four_collections(self) -> None:
        client = zabbix_client.ZabbixClient("https://zabbix.example.local", token="tok")
        with mock.patch.object(client, "call", side_effect=[[{"hostid": "1"}], [{"groupid": "2"}], [{"templateid": "3"}], [{"triggerid": "4"}]]) as m_call:
            with tempfile.TemporaryDirectory() as tmp:
                files = client.backup_snapshot(Path(tmp), profile="sec")
                self.assertEqual(set(files.keys()), {"hosts", "hostgroups", "templates", "triggers"})
                for p in files.values():
                    self.assertTrue(p.is_file())
                    self.assertIn("sec_zabbix_", p.name)
        self.assertEqual(m_call.call_count, 4)

    def test_token_goes_in_the_header_except_for_version(self) -> None:
        client = zabbix_client.ZabbixClient("https://zabbix.example.local/", token="tok")
        self.assertEqual(client.url, "https://zabbix.example.local/api_jsonrpc.php")
        with mock.patch.object(zabbix_client.urllib.request, "urlopen") as m_open:
            m_open.side_effect = lambda *a, **k: io.BytesIO(b'{"result": []}')
            client.call("apiinfo.version", auth_required=False)
            client.call("host.get")
            version, hosts = (c.args[0] for c in m_open.call_args_list)
        self.assertIsNone(version.get_header("Authorization"))
        self.assertEqual(hosts.get_header("Authorization"), "Bearer tok")

    def test_api_error_is_raised(self) -> None:
        client = zabbix_client.ZabbixClient("https://zabbix.example.local", token="tok")
        with mock.patch.object(zabbix_client.urllib.request, "urlopen", return_value=io.BytesIO(b'{"error": {"data": "No permissions"}}')):
            with self.assertRaisesRegex(RuntimeError, "No permissions"):
                client.call("host.get")


if __name__ == "__main__":
    unittest.main()
