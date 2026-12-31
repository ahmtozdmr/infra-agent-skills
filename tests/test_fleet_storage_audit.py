import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "skills" / "linux-fleet-storage-audit" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import fleet_storage_audit as fsa


class TestFleetStorageAudit(unittest.TestCase):
    def test_commented_out_fstab_entry_is_not_counted_as_active(self) -> None:
        fstab = "\n".join([
            "# UUID=1111-2222 /data1 ext4 defaults 0 2",
            "UUID=aaaa-bbbb / ext4 errors=remount-ro 0 1 # root",
        ])
        data = {
            "os": "Ubuntu 24.04 LTS",
            "fstab": fstab,
            "lsblk": [
                {"name": "sda1", "type": "part", "size": 100 * 1024 ** 3, "fstype": "ext4", "uuid": "aaaa-bbbb", "mountpoint": "/"},
                {"name": "sdb1", "type": "part", "size": 500 * 1024 ** 3, "fstype": "ext4", "uuid": "1111-2222", "mountpoint": "/data1"},
            ],
            "usage": {"/": {"used_pct": 40.0, "free_gb": 60.0}, "/data1": {"used_pct": 96.5, "free_gb": 17.5}},
        }
        res = fsa.evaluate_host_data("192.0.2.10", data, ["/", "/data1:800"])
        by_mp = {m["mount"]: m for m in res["mounts"]}

        self.assertTrue(by_mp["/"]["uuid_in_fstab"])
        self.assertEqual(by_mp["/"]["issues"], [])

        # Commented fstab line MUST NOT be treated as active
        self.assertFalse(by_mp["/data1"]["uuid_in_fstab"])
        self.assertIn("MISSING_FSTAB", by_mp["/data1"]["issues"])
        self.assertIn("CAPACITY_BELOW_MIN(500.0GB<800.0GB)", by_mp["/data1"]["issues"])
        self.assertIn("DISK_CRITICAL(96.5%)", by_mp["/data1"]["issues"])

    def evaluate(self, spec: str, **dev: str) -> list[str]:
        disk = {"name": "sda1", "type": "part", "size": 10 * 1024 ** 3, "uuid": "aaaa", "mountpoint": "/", **dev}
        data = {"lsblk": [disk], "fstab": f"{spec} / ext4 defaults 0 1", "usage": {}}
        return fsa.evaluate_host_data("h", data, ["/"])["mounts"][0]["issues"]

    def test_stable_names_in_fstab_are_accepted(self) -> None:
        self.assertEqual(self.evaluate("/dev/disk/by-uuid/aaaa"), [])
        self.assertEqual(self.evaluate("/dev/mapper/vg-root", name="vg-root", type="lvm"), [])
        self.assertEqual(self.evaluate("/dev/sda1"), ["FSTAB_USES_DEV_PATH_NOT_UUID"])
        self.assertEqual(self.evaluate("UUID=bbbb"), ["FSTAB_UUID_MISMATCH"])

    def test_one_unreachable_host_does_not_stop_the_report(self) -> None:
        with mock.patch.object(fsa.subprocess, "run", side_effect=subprocess.TimeoutExpired("ssh", 25)):
            self.assertFalse(fsa.audit_host("h", "u", ["/"], 85, 95)["ok"])
        banner = subprocess.CompletedProcess([], 0, stdout="Welcome", stderr="")
        with mock.patch.object(fsa.subprocess, "run", return_value=banner):
            self.assertIn("unexpected output", fsa.audit_host("h", "u", ["/"], 85, 95)["error"])


if __name__ == "__main__":
    unittest.main()
