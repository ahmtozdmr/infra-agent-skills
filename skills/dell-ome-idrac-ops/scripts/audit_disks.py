#!/usr/bin/env python3
"""Audit physical drives across Dell iDRAC9 servers via Redfish (stdlib-only).

Isolates errors per-controller and per-drive so a single failing controller
or unreadable drive never drops other drives (including faulty ones) from
the final report.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import os
import ssl
import sys
import urllib.request
from pathlib import Path
from typing import Any, Callable

from ome_client import idrac_ssl_context, load_dotenv


def _rf_get(ip: str, path: str, auth_header: str, ctx: ssl.SSLContext, timeout: int = 15) -> dict[str, Any]:
    req = urllib.request.Request(f"https://{ip}{path}", headers={"Authorization": auth_header, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8"))


def audit_host(
    ip: str,
    username: str,
    password: str,
    fetcher: Callable[[str, str, str, ssl.SSLContext, int], dict[str, Any]] = _rf_get,
) -> list[dict[str, Any]]:
    """Audit all controllers and drives on a single iDRAC without aborting on partial errors."""
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    ctx = idrac_ssl_context()
    rows: list[dict[str, Any]] = []

    storage = fetcher(ip, "/redfish/v1/Systems/System.Embedded.1/Storage", auth, ctx, 15)
    for member in storage.get("Members", []):
        ctrl_path = member.get("@odata.id", "")
        try:
            ctrl = fetcher(ip, ctrl_path, auth, ctx, 15)
        except Exception as exc:
            rows.append({
                "ip": ip,
                "controller": ctrl_path.rsplit("/", 1)[-1] or ctrl_path,
                "drive_id": "-",
                "health": "ERROR",
                "state": "Unreachable",
                "error": f"Controller query failed: {exc}",
            })
            continue

        ctrl_id = ctrl.get("Id", ctrl_path.rsplit("/", 1)[-1])
        for drv_ref in ctrl.get("Drives", []):
            drv_path = drv_ref.get("@odata.id", "")
            try:
                drv = fetcher(ip, drv_path, auth, ctx, 15)
            except Exception as exc:
                rows.append({
                    "ip": ip,
                    "controller": ctrl_id,
                    "drive_id": drv_path.rsplit("/", 1)[-1] or drv_path,
                    "health": "ERROR",
                    "state": "Unreachable",
                    "error": f"Drive query failed: {exc}",
                })
                continue

            cap_gb = round((drv.get("CapacityBytes") or 0) / (1024 ** 3), 1)
            status = drv.get("Status") or {}
            rows.append({
                "ip": ip,
                "controller": ctrl_id,
                "drive_id": drv.get("Id", ""),
                "model": drv.get("Model", ""),
                "media_type": drv.get("MediaType", ""),
                "capacity_gb": cap_gb,
                "state": status.get("State", ""),
                "health": status.get("Health", ""),
                "failure_predicted": drv.get("FailurePredicted"),
                "life_left_pct": drv.get("PredictedMediaLifeLeftPercent"),
            })
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Dell iDRAC9 physical drives via Redfish")
    parser.add_argument("ips", nargs="*", help="One or more iDRAC IP addresses")
    parser.add_argument("--file", type=Path, help="Optional newline-separated file of iDRAC IPs")
    parser.add_argument("--problems-only", action="store_true", help="Only print non-OK drives or errors")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    target_ips = list(args.ips)
    if args.file and args.file.is_file():
        for line in args.file.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if s and not s.startswith("#"):
                target_ips.append(s)
    if not target_ips:
        raise SystemExit("Error: provide at least one IP or --file.")

    load_dotenv()
    user = os.environ.get("IDRAC_USER", "root").strip()
    password = os.environ.get("IDRAC_PASSWORD", "").strip()
    if not password:
        raise SystemExit("Error: IDRAC_PASSWORD must be configured in environment or .env.")

    all_rows: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(audit_host, ip, user, password): ip for ip in target_ips}
        for fut, ip in futs.items():
            try:
                all_rows.extend(fut.result())
            except Exception as exc:
                all_rows.append({"ip": ip, "controller": "-", "drive_id": "-", "health": "ERROR", "error": str(exc)})

    if args.problems_only:
        all_rows = [r for r in all_rows if r.get("health") != "OK" or r.get("failure_predicted") is True]

    if args.json:
        print(json.dumps(all_rows, indent=2))
        return 0
    for r in all_rows:
        detail = r.get("error") or f"pred_fail={r.get('failure_predicted')} {r.get('capacity_gb','-')}GB {r.get('model','-')}"
        print(f"{r.get('ip','-'):<16} {r.get('controller','-'):<22} {r.get('drive_id','-'):<24} {r.get('health','-'):<10} {detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
