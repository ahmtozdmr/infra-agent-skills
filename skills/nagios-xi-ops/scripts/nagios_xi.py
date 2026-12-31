#!/usr/bin/env python3
"""Minimal, zero-dependency Nagios XI 5.x REST API v1 client and CLI."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Any

HOST_STATE_MAP = {
    "0": "UP",
    "1": "DOWN",
    "2": "UNREACHABLE",
}

SERVICE_STATE_MAP = {
    "0": "OK",
    "1": "WARNING",
    "2": "CRITICAL",
    "3": "UNKNOWN",
}


def load_dotenv(env_path: Path) -> None:
    """Load key=value pairs from .env into os.environ if not already set."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


class NagiosXIError(RuntimeError):
    """A Nagios XI API call failed or its outcome could not be confirmed."""


class NagiosXIClient:
    """Minimal Nagios XI REST API v1 client using only the Python stdlib."""

    def __init__(self, base_url: str, api_key: str, verify_ssl: bool = True, timeout: int = 60) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.ssl_context = None if verify_ssl else ssl._create_unverified_context()

    def _request(
        self,
        method: str,
        endpoint: str,
        params: dict[str, str] | None = None,
        form_data: dict[str, str] | None = None,
    ) -> Any:
        query: dict[str, str] = {"apikey": self.api_key, "pretty": "1"}
        if params:
            query.update(params)

        url = f"{self.base_url}/api/v1/{endpoint.lstrip('/')}?{urllib.parse.urlencode(query)}"
        body_bytes = urllib.parse.urlencode(form_data).encode("utf-8") if form_data is not None else None
        req = urllib.request.Request(url, data=body_bytes, method=method)
        if body_bytes is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")

        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_context) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise NagiosXIError(f"HTTP {exc.code} ({method} {endpoint}): {body}") from exc
        except urllib.error.URLError as exc:
            raise NagiosXIError(f"Connection error ({method} {endpoint}): {exc.reason}") from exc

        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise NagiosXIError(f"Response is not JSON ({method} {endpoint})") from exc
        # The API can report a failure in the body of an HTTP 200 response.
        if isinstance(data, dict) and data.get("error"):
            raise NagiosXIError(f"API error ({method} {endpoint}): {json.dumps(data, ensure_ascii=False)}")
        return data

    def get(self, endpoint: str, params: dict[str, str] | None = None) -> Any:
        """Perform a read-only GET request."""
        return self._request("GET", endpoint, params=params)

    def post(self, endpoint: str, data: dict[str, str] | None = None, params: dict[str, str] | None = None) -> Any:
        """Perform a POST request with form-encoded body."""
        return self._request("POST", endpoint, params=params, form_data=data or {})

    def put(self, endpoint: str, data: dict[str, str] | None = None, params: dict[str, str] | None = None) -> Any:
        """Perform a PUT request (Nagios XI 5.x reads PUT parameters from the URL query string)."""
        merged: dict[str, str] = {}
        if data:
            merged.update(data)
        if params:
            merged.update(params)
        return self._request("PUT", endpoint, params=merged)

    def delete(self, endpoint: str, params: dict[str, str] | None = None) -> Any:
        """Perform a DELETE request."""
        return self._request("DELETE", endpoint, params=params)

    def apply_config(self, poll_interval: float = 2.0, max_polls: int = 30) -> dict[str, Any]:
        """Trigger system/applyconfig and wait until it has completed successfully.

        Raises NagiosXIError if the command fails or cannot be confirmed in time.
        Polling needs Nagios XI 5.5.0 or later (system/command endpoint).
        """
        resp = self.post("system/applyconfig")
        cmd_id = resp.get("command_id") if isinstance(resp, dict) else None
        if not cmd_id:
            raise NagiosXIError(f"applyconfig returned no command_id, so its result is unknown: {resp}")
        for _ in range(max_polls):
            time.sleep(poll_interval)
            st = self.get(f"system/command/{cmd_id}")
            item = st[0] if isinstance(st, list) and st else st
            # status_code 2 means completed; result_code is only meaningful after that.
            if not isinstance(item, dict) or str(item.get("status_code")) != "2":
                continue
            if str(item.get("result_code")) != "0":
                raise NagiosXIError(
                    f"applyconfig failed (command {cmd_id}, result_code={item.get('result_code')}): {item.get('result', '')}"
                )
            return {"apply": resp, "command": item}
        raise NagiosXIError(f"applyconfig not confirmed after {max_polls} polls (command {cmd_id}); check it in Nagios XI")


def build_client(profile: str | None = None, env_path: Path | None = None) -> NagiosXIClient:
    """Create NagiosXIClient from environment variables or a local .env file."""
    if env_path is not None:
        load_dotenv(env_path)
    else:
        load_dotenv(Path.cwd() / ".env")

    prefix = f"{profile.strip().upper()}_" if profile else ""
    url_key = f"{prefix}NAGIOS_XI_URL"
    api_key_name = f"{prefix}NAGIOS_API_KEY"
    verify_key = f"{prefix}NAGIOS_VERIFY_SSL"

    base_url = os.environ.get(url_key, "").strip()
    api_key = os.environ.get(api_key_name, "").strip()
    verify_ssl = os.environ.get(verify_key, "true").strip().lower() not in {"false", "0", "no", "off"}

    if not base_url or not api_key or api_key == "your_api_key_here":
        raise SystemExit(f"Error: {url_key} and {api_key_name} must be configured in environment or .env.")
    return NagiosXIClient(base_url=base_url, api_key=api_key, verify_ssl=verify_ssl)


def normalize_list(data: Any, key: str) -> list[dict[str, Any]]:
    """Normalize Nagios XI API responses that return a dict for 1 item or a list for many."""
    if isinstance(data, list):
        return data
    if not isinstance(data, dict):
        return []
    if key in data:
        items = data.get(key, [])
    elif f"{key}list" in data and isinstance(data[f"{key}list"], dict):
        items = data[f"{key}list"].get(key, [])
    else:
        items = []
    if isinstance(items, dict):
        return [items]
    return items if isinstance(items, list) else []


def cmd_status(client: NagiosXIClient) -> int:
    print(json.dumps(client.get("system/status"), indent=2, ensure_ascii=False))
    return 0


def cmd_hosts(client: NagiosXIClient, state_filter: str | None, as_json: bool) -> int:
    hosts = normalize_list(client.get("objects/hoststatus", {"records": "5000"}), "hoststatus")
    filtered: list[dict[str, Any]] = []
    counts = {"UP": 0, "DOWN": 0, "UNREACHABLE": 0, "OTHER": 0}
    for h in hosts:
        code = str(h.get("current_state", ""))
        name = HOST_STATE_MAP.get(code, "OTHER")
        counts[name if name in counts else "OTHER"] += 1
        if state_filter:
            f = state_filter.lower()
            if f == "problem" and code == "0":
                continue
            if f in {"up", "down", "unreachable"} and name.lower() != f:
                continue
        filtered.append(h)

    if as_json:
        print(json.dumps({"counts": counts, "hosts": filtered}, indent=2, ensure_ascii=False))
        return 0

    print(f"Total: {len(hosts)} | UP: {counts['UP']} | DOWN: {counts['DOWN']} | UNREACHABLE: {counts['UNREACHABLE']}")
    for h in sorted(filtered, key=lambda x: str(x.get("host_name", "")).lower()):
        st = HOST_STATE_MAP.get(str(h.get("current_state", "")), "?")
        out = str(h.get("output") or "").splitlines()[0][:70] if h.get("output") else ""
        print(f"{str(h.get('host_name', '-')):<36} {st:<12} {str(h.get('address', '-')):<16} {out}")
    return 0


def cmd_backup(client: NagiosXIClient, out_dir: Path, profile: str | None) -> int:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    prefix = f"{profile.strip().lower()}_" if profile else ""
    # Fetch everything before writing, so a failed call never leaves a partial backup.
    files = {
        out_dir / f"{prefix}hoststatus_{ts}.json": client.get("objects/hoststatus", {"records": "5000"}),
        out_dir / f"{prefix}config_hosts_{ts}.json": client.get("config/host"),
        out_dir / f"{prefix}config_services_{ts}.json": client.get("config/service"),
        out_dir / f"{prefix}config_hostgroups_{ts}.json": client.get("config/hostgroup"),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    for path, payload in files.items():
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Saved: {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Nagios XI 5.x REST API v1 CLI")
    parser.add_argument("--profile", help="Optional env prefix (e.g. LAB -> LAB_NAGIOS_XI_URL)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show Nagios XI system status")

    p_hosts = sub.add_parser("hosts", help="List host statuses")
    p_hosts.add_argument("--state", choices=["up", "down", "unreachable", "problem"])
    p_hosts.add_argument("--json", action="store_true")

    p_bak = sub.add_parser("backup", help="Save JSON snapshot of hosts, services, hostgroups and hoststatus")
    p_bak.add_argument("--out-dir", default="backups")

    args = parser.parse_args(argv)
    client = build_client(profile=args.profile)

    try:
        if args.command == "status":
            return cmd_status(client)
        if args.command == "hosts":
            return cmd_hosts(client, args.state, args.json)
        if args.command == "backup":
            return cmd_backup(client, Path(args.out_dir), args.profile)
    except NagiosXIError as exc:
        print(f"Error: {exc}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
