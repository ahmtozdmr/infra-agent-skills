#!/usr/bin/env python3
"""Zero-dependency multi-profile Zabbix JSON-RPC API client and CLI."""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime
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


class ZabbixClient:
    """Minimal Zabbix JSON-RPC client supporting Bearer tokens and user.login."""

    def __init__(self, url: str, token: str = "", username: str = "", password: str = "", verify_ssl: bool = True, timeout: int = 30) -> None:
        self.url = url.rstrip("/")
        if not self.url.endswith("api_jsonrpc.php"):
            self.url += "/api_jsonrpc.php"
        self.token = token
        self.username = username
        self.password = password
        self.timeout = timeout
        self.ssl_context = None if verify_ssl else ssl._create_unverified_context()
        self._req_id = 0

    def call(self, method: str, params: Any = None, auth_required: bool = True) -> Any:
        self._req_id += 1
        if auth_required and not self.token:
            self.login()
        payload = {"jsonrpc": "2.0", "method": method, "params": params if params is not None else {}, "id": self._req_id}
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(self.url, data=data, method="POST")
        req.add_header("Content-Type", "application/json-rpc")
        if auth_required and self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ssl_context) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"HTTP {exc.code} ({method}): {exc.read().decode('utf-8', 'replace')[:400]}") from exc
        if "error" in body:
            raise RuntimeError(f"Zabbix API error ({method}): {body['error']}")
        return body.get("result")

    def login(self) -> None:
        if not (self.username and self.password):
            raise RuntimeError("Zabbix API token or username/password is required.")
        self.token = self.call("user.login", {"username": self.username, "password": self.password}, auth_required=False)

    def backup_snapshot(self, out_dir: Path, profile: str | None = None) -> dict[str, Path]:
        """Export hosts, hostgroups, templates, and triggers to timestamped JSON files."""
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        pfx = f"{profile.lower()}_" if profile else ""
        datasets = {
            "hosts": self.call("host.get", {"output": "extend", "selectInterfaces": "extend", "selectGroups": "extend", "selectParentTemplates": ["templateid", "name"]}),
            "hostgroups": self.call("hostgroup.get", {"output": "extend"}),
            "templates": self.call("template.get", {"output": ["templateid", "host", "name"], "selectGroups": ["groupid", "name"]}),
            "triggers": self.call("trigger.get", {"output": ["triggerid", "description", "priority", "status", "value"], "selectHosts": ["hostid", "host"]}),
        }
        written: dict[str, Path] = {}
        for name, data in datasets.items():
            path = out_dir / f"{pfx}zabbix_{name}_{ts}.json"
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            written[name] = path
        return written


def build_client(profile: str | None = None) -> ZabbixClient:
    load_dotenv()
    prefix = f"{profile.strip().upper()}_" if profile else ""
    url = os.environ.get(f"{prefix}ZABBIX_URL", "").strip()
    token = os.environ.get(f"{prefix}ZABBIX_API_TOKEN", "").strip()
    user = os.environ.get(f"{prefix}ZABBIX_USER", "").strip()
    password = os.environ.get(f"{prefix}ZABBIX_PASSWORD", "").strip()
    verify = os.environ.get(f"{prefix}ZABBIX_VERIFY_SSL", "true").strip().lower() not in {"false", "0", "no", "off"}
    if not url:
        raise SystemExit(f"Error: {prefix}ZABBIX_URL is not set in environment or .env.")
    return ZabbixClient(url=url, token=token, username=user, password=password, verify_ssl=verify)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-profile Zabbix JSON-RPC CLI")
    parser.add_argument("--profile", help="Env prefix (e.g. secondary -> SECONDARY_ZABBIX_URL)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version")
    sub.add_parser("hosts")
    sub.add_parser("hostgroups")
    sub.add_parser("triggers")
    sub.add_parser("problems")
    p_bak = sub.add_parser("backup")
    p_bak.add_argument("--out-dir", default="backups")
    args = parser.parse_args(argv)

    client = build_client(profile=args.profile)
    if args.command == "version":
        print(client.call("apiinfo.version", [], auth_required=False))
    elif args.command == "hosts":
        print(json.dumps(client.call("host.get", {"output": ["hostid", "host", "name", "status"], "selectInterfaces": ["ip"]}), indent=2, ensure_ascii=False))
    elif args.command == "hostgroups":
        print(json.dumps(client.call("hostgroup.get", {"output": "extend"}), indent=2, ensure_ascii=False))
    elif args.command == "triggers":
        print(json.dumps(client.call("trigger.get", {"output": ["triggerid", "description", "priority", "status"], "selectHosts": ["host"]}), indent=2, ensure_ascii=False))
    elif args.command == "problems":
        print(json.dumps(client.call("problem.get", {"output": ["eventid", "name", "severity", "clock", "acknowledged"], "recent": True}), indent=2, ensure_ascii=False))
    elif args.command == "backup":
        for name, path in client.backup_snapshot(Path(args.out_dir), profile=args.profile).items():
            print(f"Saved {name}: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
