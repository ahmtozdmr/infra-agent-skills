#!/usr/bin/env python3
"""Stdlib-only Dell OpenManage Enterprise (OME 4.x) REST API client and CLI."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any


def load_dotenv(env_path: Path | None = None) -> None:
    path = env_path or (Path.cwd() / ".env")
    if not path.is_file():
        return
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def make_ssl_context(verify_raw: str | None) -> ssl.SSLContext:
    val = (verify_raw or "true").strip().lower()
    if val in {"false", "0", "no", "off"}:
        return ssl._create_unverified_context()
    if val in {"true", "1", "yes", "on", ""}:
        return ssl.create_default_context()
    return ssl.create_default_context(cafile=verify_raw.strip())


def idrac_ssl_context() -> ssl.SSLContext:
    """TLS context for iDRAC calls, from IDRAC_VERIFY_SSL (true, false or a CA file path).

    Off unless set, because iDRACs ship with self-signed certificates.
    """
    return make_ssl_context(os.environ.get("IDRAC_VERIFY_SSL", "").strip() or "false")


def on_host(base_url: str, location: str) -> str:
    """Resolve a server-supplied link on base_url's host, so credentials never go elsewhere."""
    parts = urllib.parse.urlsplit(location)
    path = parts.path if parts.path.startswith("/") else f"/{parts.path}"
    return f"{base_url}{path}" + (f"?{parts.query}" if parts.query else "")


class OMEClient:
    """Minimal REST API client for Dell OpenManage Enterprise using Python stdlib."""

    def __init__(self, base_url: str, username: str, password: str, ssl_context: ssl.SSLContext | None = None, timeout: int = 20) -> None:
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.ssl_context = ssl_context
        self.timeout = timeout
        self.token: str | None = None
        self.session_id: str | None = None

    def __enter__(self) -> "OMEClient":
        self.login()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.logout()

    def _req(self, method: str, path: str, params: dict[str, Any] | None = None, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, str], bytes]:
        url = on_host(self.base_url, path)
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("X-Auth-Token", self.token)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_context) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} ({method} {path}): {body[:400]}") from exc

    def login(self) -> None:
        _, headers, body = self._req(
            "POST",
            "/api/SessionService/Sessions",
            payload={"UserName": self.username, "Password": self.password, "SessionType": "API"},
        )
        self.token = headers.get("x-auth-token")
        if not self.token:
            raise RuntimeError("OME login succeeded without X-Auth-Token header.")
        data = json.loads(body.decode("utf-8"))
        self.session_id = data.get("Id")

    def logout(self) -> None:
        if not self.session_id:
            return
        try:
            self._req("DELETE", f"/api/SessionService/Sessions('{self.session_id}')")
        except Exception:
            pass
        finally:
            self.session_id = None
            self.token = None

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        _, _, body = self._req("GET", path, params=params)
        return json.loads(body.decode("utf-8"))

    def get_paginated(self, path: str, page_size: int = 100, fetch_all: bool = False) -> list[dict[str, Any]]:
        """Fetch OData collection items, optionally following @odata.nextLink."""
        results: list[dict[str, Any]] = []
        next_path: str | None = path
        params: dict[str, Any] | None = {"$top": page_size}
        while next_path:
            page = self.get(next_path, params=params)
            results.extend(page.get("value", []))
            if not fetch_all:
                break
            next_path = page.get("@odata.nextLink")
            params = None
        return results

    def check_mcp_health(self) -> dict[str, Any]:
        """Probe OME 4.8+ built-in MCP liveness endpoint (/mcphealth/live)."""
        try:
            code, _, body = self._req("GET", "/mcphealth/live")
            return {"reachable": True, "status": code, "body": body.decode("utf-8", errors="replace").strip()}
        except Exception as exc:
            return {"reachable": False, "error": str(exc)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dell OpenManage Enterprise CLI")
    parser.add_argument("command", choices=["test", "devices", "alerts"])
    parser.add_argument("--top", type=int, default=20, help="Page size or max items (ignored when --all is used)")
    parser.add_argument("--all", action="store_true", help="Follow @odata.nextLink across all pages")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    load_dotenv()
    url = os.environ.get("OME_URL", "").strip()
    user = os.environ.get("OME_USER", "").strip()
    password = os.environ.get("OME_PASSWORD", "").strip()
    if not all([url, user, password]):
        raise SystemExit("Error: OME_URL, OME_USER, and OME_PASSWORD must be set in environment or .env.")

    ctx = make_ssl_context(os.environ.get("OME_VERIFY_SSL"))
    with OMEClient(url, user, password, ssl_context=ctx) as client:
        if args.command == "test":
            info = client.get("/api/ApplicationService/Info")
            out = {
                "version": info.get("Version"),
                "build": info.get("BuildNumber"),
                "mcp_health": client.check_mcp_health(),
            }
            print(json.dumps(out, indent=2))
        elif args.command == "devices":
            items = client.get_paginated("/api/DeviceService/Devices", page_size=args.top, fetch_all=args.all)
            if args.json:
                print(json.dumps(items, indent=2))
                return 0
            for d in items:
                mgmt = d.get("DeviceManagement") or []
                ip = mgmt[0].get("NetworkAddress", "-") if mgmt else "-"
                print(f"[{d.get('Id')}] {d.get('DeviceName', '-')} | {d.get('Model', '-')} | {ip} | status={d.get('Status')}")
        elif args.command == "alerts":
            items = client.get_paginated("/api/AlertService/Alerts", page_size=args.top, fetch_all=args.all)
            if args.json:
                print(json.dumps(items, indent=2))
                return 0
            for a in items:
                print(f"[{a.get('SeverityName', a.get('SeverityType', '-'))}] {a.get('AlertDeviceName', '-')} | {a.get('Message', '-')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
