#!/usr/bin/env python3
"""Audit physical drives across one or more Dell iDRAC9 servers via Redfish (stdlib-only)."""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import json
import os
import ssl
import sys
import urllib.request
from typing import Any

from ome_client import load_dotenv


def _rf_get(ip: str, path: str, auth_header: str, ctx: ssl.SSLContext, timeout: int = 15) -> dict[str, Any]:
    req = urllib.request.Request(f"https://{ip}{path}", headers={"Authorization": auth_header, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8"))


def audit_host(ip: str, username: str, password: str) -> list[dict[str, Any]]:
    auth = "Basic " + base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    ctx = ssl._create_unverified_context()
    rows: list[dict[str, Any]] = []
    storage = _rf_get(ip, "/redfish/v1/Systems/System.Embedded.1/Storage", auth, ctx)
    for member in storage.get("Members", []):
        ctrl = _rf_get(ip, member["@odata.id"], auth, ctx)
        for drv_ref in ctrl.get("Drives", []):
            drv = _rf_get(ip, drv_ref["@odata.id"], auth, ctx)
            cap_gb = round((drv.get("CapacityBytes") or 0) / (1024 ** 3), 1)
            status = drv.get("Status") or {}
            rows.append({
                "ip": ip,
                "controller": ctrl.get("Id", ""),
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
    parser.add_argument("ips", nargs="+", help="One or more iDRAC IP addresses")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    load_dotenv()
    user = os.environ.get("IDRAC_USER", "root").strip()
    password = os.environ.get("IDRAC_PASSWORD", "").strip()
    if not password:
        raise SystemExit("Error: IDRAC_PASSWORD must be configured in environment or .env.")

    all_rows: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        futs = {ex.submit(audit_host, ip, user, password): ip for ip in args.ips}
        for fut, ip in futs.items():
            try:
                all_rows.extend(fut.result())
            except Exception as exc:
                all_rows.append({"ip": ip, "health": "ERROR", "model": str(exc)})

    if args.json:
        print(json.dumps(all_rows, indent=2))
        return 0
    for r in all_rows:
        print(f"{r.get('ip','-'):<16} {r.get('drive_id','-'):<24} {r.get('health','-'):<10} pred_fail={r.get('failure_predicted')} {r.get('capacity_gb','-')}GB {r.get('model','-')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
