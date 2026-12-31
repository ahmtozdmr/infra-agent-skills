#!/usr/bin/env python3
"""Collect Dell iDRAC9 TSR (SupportAssist Collection) logs via Redfish using Python stdlib."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from ome_client import load_dotenv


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
    ctx = ssl._create_unverified_context()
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
    task_url = task_loc if task_loc.startswith("http") else f"{base}{task_loc}"

    deadline = time.time() + timeout_sec
    download_url: str | None = None
    while time.time() < deadline:
        code, headers, body = send("GET", task_url)
        ctype = headers.get("content-type", "").lower()
        if code == 200 and ("zip" in ctype or "octet-stream" in ctype):
            return _write_zip(body, out_dir, ip, label)
        if code in (200, 301, 302, 303, 307, 308) and headers.get("location"):
            loc = headers["location"]
            download_url = loc if loc.startswith("http") else f"{base}{loc}"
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
                        loc = hdr.split(":", 1)[1].strip()
                        download_url = loc if loc.startswith("http") else f"{base}{loc}"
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
    parts = [p for p in [sanitize(label), sanitize(ip), "TSR"] if p]
    out_path = out_dir / f"{'_'.join(parts)}.zip"
    out_path.write_bytes(data)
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
