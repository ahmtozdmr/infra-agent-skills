#!/usr/bin/env python3
"""Zero-dependency Python network probes for Nagios XI onboarding & auditing.

Includes:
- ICMP ping reachability check
- Pure-Python SNMPv2c GET probe (UDP/161)
- Pure-Python NSClient++ check_nt probe (TCP/12489)
- HTTP/HTTPS UI fingerprinting (status, Server, WWW-Authenticate, <title>)
"""

from __future__ import annotations

import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from typing import Any


def ping_host(ip: str, count: int = 2, timeout_sec: int = 1) -> bool:
    """Return True if host responds to ICMP ping."""
    result = subprocess.run(
        ["ping", "-c", str(count), "-W", str(timeout_sec), ip],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return result.returncode == 0


def snmp_get(ip: str, oid: str, community: str = "public", port: int = 161, timeout: float = 2.0) -> str | None:
    """Minimal SNMPv2c GET request returning printable ASCII strings from the response."""

    def encode_len(n: int) -> bytes:
        if n < 0x80:
            return bytes([n])
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(b)]) + b

    def encode_oid(oid_str: str) -> bytes:
        parts = [int(x) for x in oid_str.strip(".").split(".")]
        out = bytearray([parts[0] * 40 + parts[1]])
        for p in parts[2:]:
            if p == 0:
                out.append(0)
            else:
                tmp = []
                while p > 0:
                    tmp.append(p & 0x7F)
                    p >>= 7
                for i in range(len(tmp) - 1, -1, -1):
                    out.append(tmp[i] | (0x80 if i > 0 else 0))
        return b"\x06" + encode_len(len(out)) + bytes(out)

    def tlv(tag: int, val: bytes) -> bytes:
        return bytes([tag]) + encode_len(len(val)) + val

    vb = tlv(0x30, encode_oid(oid) + b"\x05\x00")
    pdu = tlv(0xA0, b"\x02\x01\x01\x02\x01\x00\x02\x01\x00" + tlv(0x30, vb))
    msg = tlv(0x30, b"\x02\x01\x01" + tlv(0x04, community.encode("utf-8")) + pdu)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(msg, (ip, port))
        data, _ = sock.recvfrom(4096)
        tokens = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{4,}", data)]
        return " / ".join(tokens[-3:]) if tokens else ""
    except OSError:
        return None
    finally:
        sock.close()


def check_nt_query(ip: str, password: str, opcode: str, arg: str = "", port: int = 12489, timeout: float = 3.0) -> str | None:
    """Query an NSClient++ agent via check_nt protocol.

    Common opcodes:
    - "1": CLIENTVERSION
    - "4": USEDDISKSPACE (arg="C" -> returns "free&total")
    - "5": SERVICESTATE  (arg="Spooler" -> returns state)
    - "7": MEMUSE        (returns "total&used")
    """
    payload = f"{password}&{opcode}" + (f"&{arg}" if arg else "") + "\n"
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.sendall(payload.encode("utf-8"))
            data = sock.recv(4096)
            return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return None


def http_fingerprint(ip: str, port: int = 80, use_https: bool = False, timeout: float = 3.0) -> dict[str, Any]:
    """Fetch HTTP/HTTPS headers and <title> to identify appliances (UPS, Smart PDU, BMC, etc.)."""
    scheme = "https" if use_https else "http"
    url = f"{scheme}://{ip}:{port}/" if port not in (80, 443) else f"{scheme}://{ip}/"
    req = urllib.request.Request(url, headers={"User-Agent": "nagios-xi-ops-probe/1.0"})
    ctx = ssl._create_unverified_context() if use_https else None

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read(4096).decode("utf-8", errors="ignore")
            title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
            return {
                "reachable": True,
                "status": resp.status,
                "final_url": resp.geturl(),
                "server": resp.headers.get("Server", ""),
                "www_authenticate": resp.headers.get("WWW-Authenticate", ""),
                "title": re.sub(r"\s+", " ", title_m.group(1)).strip()[:100] if title_m else "",
            }
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(1024).decode("utf-8", errors="ignore")
        except OSError:
            pass
        title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        return {
            "reachable": True,
            "status": exc.code,
            "final_url": url,
            "server": exc.headers.get("Server", ""),
            "www_authenticate": exc.headers.get("WWW-Authenticate", ""),
            "title": re.sub(r"\s+", " ", title_m.group(1)).strip()[:100] if title_m else "",
        }
    except Exception as exc:
        return {"reachable": False, "error": f"{type(exc).__name__}: {exc}"}
