#!/usr/bin/env python3
"""Parallel read-only SSH storage, mount, utilization, and /etc/fstab auditor (stdlib-only)."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import subprocess
import sys
from typing import Any

REMOTE_CMD = r"""
python3 - <<'PY'
import json, os, pathlib, subprocess
lsblk = json.loads(subprocess.check_output(["lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE,FSTYPE,UUID,PARTUUID,MOUNTPOINT,MODEL"], text=True))
os_rel = ""
p = pathlib.Path("/etc/os-release")
if p.is_file():
    for line in p.read_text(errors="ignore").splitlines():
        if line.startswith("PRETTY_NAME="):
            os_rel = line.split("=", 1)[1].strip('"')
fstab = pathlib.Path("/etc/fstab").read_text(errors="ignore") if pathlib.Path("/etc/fstab").is_file() else ""
usage = {}
def walk(devs):
    for d in devs:
        mp = d.get("mountpoint")
        if mp and mp.startswith("/"):
            try:
                st = os.statvfs(mp)
                total = st.f_blocks * st.f_frsize
                avail = st.f_bavail * st.f_frsize
                used = total - (st.f_bfree * st.f_frsize)
                usage[mp] = {
                    "total_gb": round(total / (1024 ** 3), 1),
                    "free_gb": round(avail / (1024 ** 3), 1),
                    "used_pct": round((used / total) * 100, 1) if total else 0.0,
                }
            except OSError:
                pass
        if d.get("children"):
            walk(d["children"])
walk(lsblk.get("blockdevices", []))
print(json.dumps({"os": os_rel, "lsblk": lsblk.get("blockdevices", []), "fstab": fstab, "usage": usage}))
PY
"""


def parse_fstab(fstab_text: str) -> list[dict[str, str]]:
    """Parse active (non-comment) /etc/fstab entries cleanly."""
    entries: list[dict[str, str]] = []
    for raw_line in fstab_text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        cols = line.split()
        if len(cols) < 3:
            continue
        entries.append({
            "spec": cols[0],
            "mountpoint": cols[1],
            "fstype": cols[2],
            "options": cols[3] if len(cols) > 3 else "",
        })
    return entries


def parse_mount_spec(spec: str) -> tuple[str, float | None]:
    """Parse '/data1' or '/data1:400' (mountpoint + optional minimum GB)."""
    if ":" in spec:
        mp, min_gb_raw = spec.rsplit(":", 1)
        return mp, float(min_gb_raw)
    return spec, None


def flatten_devices(devs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for d in devs:
        out.append(d)
        if d.get("children"):
            out.extend(flatten_devices(d["children"]))
    return out


def evaluate_host_data(
    host: str,
    data: dict[str, Any],
    expected_mounts: list[str],
    warn_pct: float = 85.0,
    crit_pct: float = 95.0,
) -> dict[str, Any]:
    """Evaluate collected host JSON against mount, fstab, capacity, and usage expectations."""
    devs = flatten_devices(data.get("lsblk", []))
    by_mp = {d.get("mountpoint"): d for d in devs if d.get("mountpoint")}
    fstab_entries = parse_fstab(data.get("fstab", ""))
    usage_map = data.get("usage", {})

    checks: list[dict[str, Any]] = []
    for raw_spec in expected_mounts:
        mp, min_gb = parse_mount_spec(raw_spec)
        dev = by_mp.get(mp)
        matching_fstab = [e for e in fstab_entries if e["mountpoint"] == mp]

        if not dev:
            checks.append({
                "mount": mp,
                "mounted": False,
                "active_in_fstab": bool(matching_fstab),
                "issues": ["NOT_MOUNTED"],
            })
            continue

        size_gb = round(int(dev.get("size") or 0) / (1024 ** 3), 1)
        uuid = dev.get("uuid") or ""
        partuuid = dev.get("partuuid") or ""
        dev_path = f"/dev/{dev.get('name', '')}"

        # Names that stay the same across reboots. The Ubuntu installer writes the by-uuid path,
        # and LVM volumes are usually listed by their /dev/mapper name.
        stable_specs = set()
        if uuid:
            stable_specs |= {f"UUID={uuid}", f"/dev/disk/by-uuid/{uuid}"}
        if partuuid:
            stable_specs |= {f"PARTUUID={partuuid}", f"/dev/disk/by-partuuid/{partuuid}"}
        if dev.get("type") == "lvm":
            stable_specs.add(f"/dev/mapper/{dev.get('name', '')}")
        fstab_uuid_ok = any(e["spec"].replace('"', "") in stable_specs for e in matching_fstab)
        fstab_dev_ok = any(e["spec"] == dev_path for e in matching_fstab)
        u = usage_map.get(mp, {})
        used_pct = u.get("used_pct")

        issues: list[str] = []
        if not matching_fstab:
            issues.append("MISSING_FSTAB")
        elif not fstab_uuid_ok and fstab_dev_ok:
            issues.append("FSTAB_USES_DEV_PATH_NOT_UUID")
        elif not fstab_uuid_ok:
            issues.append("FSTAB_UUID_MISMATCH")

        if min_gb is not None and size_gb < min_gb:
            issues.append(f"CAPACITY_BELOW_MIN({size_gb}GB<{min_gb}GB)")
        if isinstance(used_pct, (int, float)):
            if used_pct >= crit_pct:
                issues.append(f"DISK_CRITICAL({used_pct}%)")
            elif used_pct >= warn_pct:
                issues.append(f"DISK_WARNING({used_pct}%)")

        checks.append({
            "mount": mp,
            "mounted": True,
            "device": dev.get("name"),
            "fstype": dev.get("fstype"),
            "size_gb": size_gb,
            "used_pct": used_pct,
            "free_gb": u.get("free_gb"),
            "uuid_in_fstab": fstab_uuid_ok,
            "issues": issues,
        })

    unmounted = [
        {"name": d.get("name"), "size_gb": round(int(d.get("size") or 0) / (1024 ** 3), 1), "fstype": d.get("fstype")}
        for d in devs
        if d.get("type") in {"disk", "part"} and not d.get("mountpoint") and not d.get("children") and (d.get("fstype") or "") != "swap"
    ]
    return {"host": host, "ok": True, "os": data.get("os", ""), "mounts": checks, "unmounted_devices": unmounted}


def audit_host(host: str, user: str, expected_mounts: list[str], warn_pct: float, crit_pct: float, timeout: int = 15) -> dict[str, Any]:
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={timeout}",
        "-o", "StrictHostKeyChecking=accept-new",
        f"{user}@{host}",
        REMOTE_CMD,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 10, check=False)
    except subprocess.TimeoutExpired:
        return {"host": host, "ok": False, "error": f"no answer within {timeout + 10} s"}
    if proc.returncode != 0:
        return {"host": host, "ok": False, "error": (proc.stderr or proc.stdout).strip()[:200]}
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"host": host, "ok": False, "error": f"unexpected output: {proc.stdout.strip()[:150]}"}
    return evaluate_host_data(host, data, expected_mounts, warn_pct=warn_pct, crit_pct=crit_pct)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Linux fleet storage, utilization, and /etc/fstab over SSH")
    parser.add_argument("--user", required=True)
    parser.add_argument("--hosts", nargs="+", required=True)
    parser.add_argument("--expect-mount", action="append", default=["/"], help="Mount path or path:min_gb (e.g. /data1:400)")
    parser.add_argument("--warn-pct", type=float, default=85.0)
    parser.add_argument("--crit-pct", type=float, default=95.0)
    parser.add_argument("--workers", type=int, default=12)
    args = parser.parse_args(argv)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        results = list(ex.map(lambda h: audit_host(h, args.user, args.expect_mount, args.warn_pct, args.crit_pct), args.hosts))

    print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
