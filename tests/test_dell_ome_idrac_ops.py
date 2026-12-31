import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "skills" / "dell-ome-idrac-ops" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import audit_disks
import ome_client


class TestAuditDisksResilience(unittest.TestCase):
    def test_failing_controller_does_not_drop_healthy_or_critical_drives(self) -> None:
        def fake_fetch(ip, path, auth, ctx, timeout):
            if path.endswith("/Storage"):
                return {
                    "Members": [
                        {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/BrokenCtrl"},
                        {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1"},
                    ]
                }
            if path.endswith("/BrokenCtrl"):
                raise RuntimeError("HTTP 500 Internal Server Error")
            if path.endswith("/RAID.Integrated.1-1"):
                return {
                    "Id": "RAID.Integrated.1-1",
                    "Drives": [
                        {"@odata.id": "/redfish/v1/Storage/Drives/Disk.Bay.0"},
                        {"@odata.id": "/redfish/v1/Storage/Drives/Disk.Bay.1"},
                    ],
                }
            if path.endswith("/Disk.Bay.0"):
                raise TimeoutError("drive read timeout")
            if path.endswith("/Disk.Bay.1"):
                return {
                    "Id": "Disk.Bay.1",
                    "Model": "ST1200MM0099",
                    "MediaType": "HDD",
                    "CapacityBytes": 1200 * 1024 ** 3,
                    "Status": {"State": "Enabled", "Health": "Critical"},
                    "FailurePredicted": True,
                    "PredictedMediaLifeLeftPercent": 0,
                }
            raise AssertionError(f"Unexpected path: {path}")

        rows = audit_disks.audit_host("192.0.2.10", "root", "secret", fetcher=fake_fetch)
        self.assertEqual(len(rows), 3)
        by_id = {(r["controller"], r["drive_id"]): r for r in rows}
        self.assertEqual(by_id[("BrokenCtrl", "-")]["health"], "ERROR")
        self.assertEqual(by_id[("RAID.Integrated.1-1", "Disk.Bay.0")]["health"], "ERROR")
        self.assertEqual(by_id[("RAID.Integrated.1-1", "Disk.Bay.1")]["health"], "Critical")
        self.assertTrue(by_id[("RAID.Integrated.1-1", "Disk.Bay.1")]["failure_predicted"])


class TestOMEPagination(unittest.TestCase):
    def test_get_paginated_follows_next_link(self) -> None:
        client = ome_client.OMEClient("https://ome.example.local", "u", "p")
        pages = [
            {"value": [{"Id": 1}], "@odata.nextLink": "/api/DeviceService/Devices?$skip=1&$top=1"},
            {"value": [{"Id": 2}]},
        ]
        with mock.patch.object(client, "get", side_effect=pages) as m_get:
            items = client.get_paginated("/api/DeviceService/Devices", page_size=1, fetch_all=True)
        self.assertEqual([x["Id"] for x in items], [1, 2])
        self.assertEqual(m_get.call_count, 2)


if __name__ == "__main__":
    unittest.main()
