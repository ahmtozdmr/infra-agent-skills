#!/usr/bin/env python3
"""Collect Dell iDRAC9 TSR (SupportAssist Collection) logs via Redfish using Python stdlib."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

from ome_client import idrac_ssl_context, load_dotenv, on_host


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def sanitize(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")


def collect_tsr(
    ip: str,
    username: str,
    password: str,
    out_dir: Path,
    label: str = "",
    selectors: list[str] | None = None,
    poll_interval: int = 10,
    timeout_sec: int = 900,
) -> Path:
    base = f"https://{ip}"
    selectors = selectors or ["HWData", "TTYLogs"]
    auth_val = "Basic " + base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    ctx = idrac_ssl_context()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())

    def send(method: str, url: str, payload: dict | None = None, timeout: int = 30) -> tuple[int, dict[str, str], bytes]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", auth_val)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()

    action_url = f"{base}/redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DellLCService/Actions/DellLCService.SupportAssistCollection"
    code, headers, body = send("POST", action_url, {"ShareType": "Local", "DataSelectorArrayIn": selectors})
    if code not in (200, 202):
        raise RuntimeError(f"Failed to start TSR on {ip} (HTTP {code}): {body.decode('utf-8', 'replace')[:400]}")

    task_loc = headers.get("location")
    if not task_loc:
        raise RuntimeError("Missing Location header for TSR task.")
    task_url = on_host(base, task_loc)

    deadline = time.time() + timeout_sec
    download_url: str | None = None
    while time.time() < deadline:
        code, headers, body = send("GET", task_url)
        ctype = headers.get("content-type", "").lower()
        if code == 200 and ("zip" in ctype or "octet-stream" in ctype):
            return _write_zip(body, out_dir, ip, label)
        if code in (200, 301, 302, 303, 307, 308) and headers.get("location"):
            download_url = on_host(base, headers["location"])
            break
        if code in (200, 202):
            try:
                doc = json.loads(body.decode("utf-8"))
            except ValueError:
                doc = {}
            state = str(doc.get("TaskState") or doc.get("JobState") or "").lower()
            if state in {"exception", "killed", "failed", "completedwithexception"}:
                raise RuntimeError(f"TSR job failed on {ip} ({state}): {doc}")
            if state == "completed":
                for hdr in (doc.get("Payload") or {}).get("HttpHeaders") or []:
                    if isinstance(hdr, str) and hdr.lower().startswith("location:"):
                        download_url = on_host(base, hdr.split(":", 1)[1].strip())
                        break
                if download_url:
                    break
                raise RuntimeError(f"TSR completed without download URL: {doc}")
        time.sleep(poll_interval)
    else:
        raise TimeoutError(f"TSR collection timed out after {timeout_sec}s on {ip}.")

    code, _, data = send("GET", download_url, timeout=180)
    if code != 200:
        raise RuntimeError(f"TSR download failed (HTTP {code}) from {download_url}")
    return _write_zip(data, out_dir, ip, label)


def _write_zip(data: bytes, out_dir: Path, ip: str, label: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    name = "_".join(p for p in [sanitize(label), sanitize(ip), "TSR", stamp] if p)
    out_path = out_dir / f"{name}.zip"
    attempt = 1
    while True:
        try:
            with out_path.open("xb") as fh:  # never overwrite an earlier collection
                fh.write(data)
            break
        except FileExistsError:
            attempt += 1
            out_path = out_dir / f"{name}_{attempt}.zip"
    print(f"Saved TSR: {out_path} ({len(data) / (1024 * 1024):.2f} MB)")
    return out_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect Dell iDRAC9 TSR log via Redfish")
    parser.add_argument("--ip", required=True)
    parser.add_argument("--label", default="")
    parser.add_argument("--out-dir", default="tsr_logs")
    parser.add_argument("--selectors", nargs="+", default=["HWData", "TTYLogs"])
    args = parser.parse_args(argv)

    load_dotenv()
    user = os.environ.get("IDRAC_USER", "root").strip()
    password = os.environ.get("IDRAC_PASSWORD", "").strip()
    if not password:
        raise SystemExit("Error: IDRAC_PASSWORD must be configured in environment or .env.")

    collect_tsr(args.ip, user, password, Path(args.out_dir), label=args.label, selectors=args.selectors)
    return 0


if __name__ == "__main__":
    sys.exit(main())
