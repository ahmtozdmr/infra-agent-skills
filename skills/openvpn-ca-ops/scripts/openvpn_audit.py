#!/usr/bin/env python3
"""Zero-dependency OpenVPN log, status (v1/v2/v3), and EasyRSA index.txt auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Matches real OpenVPN 2.4/2.5/2.6 VERIFY ERROR lines in both colon and comma styles:
#   VERIFY ERROR: depth=0, error=certificate has expired: CN=client01, serial=...
#   VERIFY ERROR: depth=0, error=certificate revoked: C=US, O=Example, CN=client02
#   VERIFY ERROR: depth=0, error=CRL has expired, subject=CN=client03
VERIFY_ERR_RE = re.compile(
    r"VERIFY ERROR:\s*(?:depth=\d+,\s*)?error=([^:,\n]+)(?::\s*([^\n]+)|,\s*subject=([^\n]+))?",
    re.I,
)
# OpenVPN logs separate subject fields with ", "; index.txt separates them with "/".
CN_LOG_RE = re.compile(r"\bCN=((?:\\.|[^,\n])+)")
CN_INDEX_RE = re.compile(r"/CN=(.+?)(?=/[A-Za-z][\w.]*=|$)")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9A-Fa-f]{2})+")
PEER_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}:\d+)\b")
TLS_GENERIC_RE = re.compile(
    r"(TLS Auth Error:[^,\n]+|TLS Error:[^,\n]+|CRL has expired|certificate has expired|certificate revoked|certificate is not yet valid)",
    re.I,
)


def cn_from_log(text: str) -> str | None:
    """Return the full Common Name from an OpenVPN log subject, spaces included."""
    m = CN_LOG_RE.search(text)
    return re.sub(r"\\(.)", r"\1", m.group(1)).strip() if m else None


def cn_from_index(subject: str) -> str | None:
    """Return the full Common Name from an index.txt subject.

    OpenSSL writes non-ASCII bytes there as \\xNN, so they are decoded back to text.
    """
    m = CN_INDEX_RE.search(subject)
    if not m:
        return None
    return HEX_ESCAPE_RE.sub(
        lambda h: bytes.fromhex(h.group(0).replace("\\x", "")).decode("utf-8", errors="replace"), m.group(1)
    ).strip()


def parse_easyrsa_index(path: Path, now: datetime | None = None) -> list[dict[str, Any]]:
    """Parse EasyRSA pki/index.txt into structured certificate records."""
    records: list[dict[str, Any]] = []
    ref_now = now or datetime.now(timezone.utc)
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 6:
            continue
        status_code, exp_raw, rev_raw, serial, _, subject = parts[:6]
        cn = cn_from_index(subject) or subject.strip()
        days_left = None
        exp_clean = exp_raw.rstrip("Z")
        for fmt in ("%y%m%d%H%M%S", "%Y%m%d%H%M%S"):
            try:
                exp_dt = datetime.strptime(exp_clean, fmt).replace(tzinfo=timezone.utc)
                days_left = (exp_dt - ref_now).days
                break
            except ValueError:
                continue
        records.append({
            "status": {"V": "VALID", "R": "REVOKED", "E": "EXPIRED"}.get(status_code, status_code),
            "cn": cn,
            "serial": serial,
            "expires_utc": exp_raw,
            "days_left": days_left,
            "revoked_utc": rev_raw or None,
        })
    return records


def parse_openvpn_log(path: Path) -> dict[str, Any]:
    """Extract certificate/TLS failure reasons and affected CNs from an OpenVPN log."""
    by_cn: dict[str, Counter[str]] = defaultdict(Counter)
    by_peer: dict[str, Counter[str]] = defaultdict(Counter)
    by_reason: Counter[str] = Counter()

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = VERIFY_ERR_RE.search(line)
        if m:
            reason = m.group(1).strip()
            subject_blob = (m.group(2) or m.group(3) or line).strip()
            cn = cn_from_log(subject_blob) or "UNKNOWN_CN"
            by_cn[cn][reason] += 1
            by_reason[reason] += 1
            peer_m = PEER_RE.search(line)
            if peer_m:
                by_peer[peer_m.group(1)][reason] += 1
            continue

        # Repeats the reason of the VERIFY ERROR line just before it.
        if "Sent fatal SSL alert" in line:
            continue

        m2 = TLS_GENERIC_RE.search(line)
        if m2:
            reason = m2.group(1).strip()
            by_reason[reason] += 1
            cn = cn_from_log(line)
            if cn:
                by_cn[cn][reason] += 1
            peer_m = PEER_RE.search(line)
            if peer_m:
                by_peer[peer_m.group(1)][reason] += 1

    return {
        "reason_counts": dict(by_reason.most_common()),
        "failed_clients": {cn: dict(cnt) for cn, cnt in sorted(by_cn.items())},
        "failed_peers": {peer: dict(cnt) for peer, cnt in sorted(by_peer.items())},
    }


def parse_status_log(path: Path) -> list[str]:
    """Return currently connected client Common Names from OpenVPN status log (v1, v2, or v3).

    Sessions listed as UNDEF have not authenticated yet, so they are left out.
    """
    connected: list[str] = []
    in_v1_clients = False
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("CLIENT_LIST,"):
            parts = line.split(",")
            if len(parts) > 1 and parts[1]:
                connected.append(parts[1])
        elif line.startswith("CLIENT_LIST\t"):
            parts = line.split("\t")
            if len(parts) > 1 and parts[1]:
                connected.append(parts[1])
        elif line.startswith("Common Name,Real Address"):
            in_v1_clients = True
        elif line.startswith("ROUTING TABLE") or line.startswith("GLOBAL STATS"):
            in_v1_clients = False
        elif in_v1_clients and "," in line:
            cn = line.split(",", 1)[0].strip()
            if cn:
                connected.append(cn)
    return sorted(set(connected) - {"UNDEF"})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit OpenVPN logs, active sessions, and EasyRSA index")
    parser.add_argument("--log", type=Path, help="Path to openvpn.log")
    parser.add_argument("--status", type=Path, help="Path to openvpn-status.log")
    parser.add_argument("--index", type=Path, help="Path to EasyRSA pki/index.txt")
    parser.add_argument("--expiring-days", type=int, default=30, help="Warn if valid cert expires within N days")
    args = parser.parse_args(argv)

    inputs = [p for p in (args.log, args.status, args.index) if p]
    if not inputs:
        parser.error("give at least one of --log, --status or --index")
    for path in inputs:
        if not path.is_file():
            parser.error(f"file not found: {path}")

    report: dict[str, Any] = {}
    if args.log:
        report["log_audit"] = parse_openvpn_log(args.log)
    if args.status:
        report["connected_clients"] = parse_status_log(args.status)
    if args.index:
        certs = parse_easyrsa_index(args.index)
        report["certs_summary"] = {
            "total": len(certs),
            "valid": sum(1 for c in certs if c["status"] == "VALID" and (c["days_left"] is None or c["days_left"] >= 0)),
            "revoked": sum(1 for c in certs if c["status"] == "REVOKED"),
            "expired": sum(1 for c in certs if c["status"] == "EXPIRED" or (c["status"] == "VALID" and c["days_left"] is not None and c["days_left"] < 0)),
            "expiring_soon": [c for c in certs if c["status"] == "VALID" and c["days_left"] is not None and 0 <= c["days_left"] <= args.expiring_days],
        }

    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
