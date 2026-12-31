#!/usr/bin/env python3
"""Zero-dependency Python network probes for Nagios XI onboarding & auditing.

Includes:
- ICMP ping reachability check
- Pure-Python SNMPv2c GET probe (UDP/161)
- Pure-Python NSClient++ check_nt probe (TCP/12489)
- HTTP/HTTPS UI fingerprinting (status, Server, WWW-Authenticate, <title>)
"""

from __future__ import annotations

import random
import re
import socket
import ssl
import subprocess
import time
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


class SNMPError(RuntimeError):
    """The SNMP agent replied, but not with a value for the requested OID."""


_SNMP_MISSING = {0x80: "noSuchObject", 0x81: "noSuchInstance", 0x82: "endOfMibView"}


def _read_tlv(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """Read one BER element at pos and return (tag, value, next position)."""
    try:
        tag, size = data[pos], data[pos + 1]
        pos += 2
        if size & 0x80:
            octets = size & 0x7F
            size = int.from_bytes(data[pos:pos + octets], "big")
            pos += octets
    except IndexError:
        raise SNMPError("malformed SNMP reply") from None
    if pos + size > len(data):
        raise SNMPError("malformed SNMP reply")
    return tag, data[pos:pos + size], pos + size


def _decode_oid(raw: bytes) -> str:
    arcs: list[int] = []
    value = 0
    for byte in raw:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
    if not arcs:
        return ""
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in [first, arcs[0] - first * 40, *arcs[1:]])


def _decode_snmp_value(tag: int, raw: bytes) -> str:
    if tag == 0x02:  # INTEGER
        return str(int.from_bytes(raw, "big", signed=True))
    if tag in (0x41, 0x42, 0x43, 0x46):  # Counter32, Gauge32, TimeTicks, Counter64
        return str(int.from_bytes(raw, "big"))
    if tag == 0x40:  # IpAddress
        return ".".join(str(b) for b in raw)
    if tag == 0x06:  # OBJECT IDENTIFIER
        return _decode_oid(raw)
    if tag == 0x04:  # OCTET STRING: text when printable, otherwise hex (e.g. MAC addresses)
        try:
            text = raw.rstrip(b"\x00").decode("utf-8")
        except UnicodeDecodeError:
            return raw.hex(":")
        return text if all(c.isprintable() or c in "\r\n\t" for c in text) else raw.hex(":")
    if tag == 0x05:  # NULL
        return ""
    return raw.hex(":")


def _parse_snmp_response(data: bytes, request_id: int) -> str | None:
    """Return the value in a GET response, or None if it answers another request."""
    _, message, _ = _read_tlv(data)
    _, _, pos = _read_tlv(message)  # version
    _, _, pos = _read_tlv(message, pos)  # community
    pdu_tag, pdu, _ = _read_tlv(message, pos)
    if pdu_tag != 0xA2:
        raise SNMPError("malformed SNMP reply")
    _, reply_id, pos = _read_tlv(pdu)
    if int.from_bytes(reply_id, "big", signed=True) != request_id:
        return None
    _, status, pos = _read_tlv(pdu, pos)
    _, _, pos = _read_tlv(pdu, pos)  # error-index
    if any(status):
        raise SNMPError(f"SNMP agent returned error-status {int.from_bytes(status, 'big')}")
    _, bindings, _ = _read_tlv(pdu, pos)
    _, binding, _ = _read_tlv(bindings)
    _, _, pos = _read_tlv(binding)  # OID
    tag, value, _ = _read_tlv(binding, pos)
    if tag in _SNMP_MISSING:
        raise SNMPError(f"OID not available on this device ({_SNMP_MISSING[tag]})")
    return _decode_snmp_value(tag, value)


def snmp_get(ip: str, oid: str, community: str = "public", port: int = 161, timeout: float = 2.0) -> str | None:
    """Send an SNMPv2c GET and return the OID's value as text.

    Returns None when nothing answers. Raises SNMPError when the agent answers
    without a value (unknown OID, SNMP error, malformed reply).
    """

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
    request_id = random.randint(0x01000000, 0x7FFFFFFF)  # always exactly four bytes
    encoded_id = tlv(0x02, request_id.to_bytes(4, "big"))
    pdu = tlv(0xA0, encoded_id + b"\x02\x01\x00\x02\x01\x00" + tlv(0x30, vb))
    msg = tlv(0x30, b"\x02\x01\x01" + tlv(0x04, community.encode("utf-8")) + pdu)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    deadline = time.monotonic() + timeout
    try:
        sock.sendto(msg, (ip, port))
        while (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            data, _ = sock.recvfrom(65535)
            value = _parse_snmp_response(data, request_id)
            if value is not None:
                return value
        return None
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
