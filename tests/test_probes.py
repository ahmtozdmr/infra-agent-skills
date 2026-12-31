"""Tests for the SNMP probe against a local fake agent (stdlib only)."""

import socket
import sys
import threading
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "skills" / "nagios-xi-ops" / "scripts"
sys.path.insert(0, str(SCRIPTS))

import probes  # noqa: E402

OID = "1.3.6.1.4.1.674.10892.5.1.3.12.0"
COMMUNITY = "private-community"


def tlv(tag, value):
    size = len(value)
    length = bytes([size]) if size < 0x80 else b"\x82" + size.to_bytes(2, "big")
    return bytes([tag]) + length + value


def read(data, pos=0):
    """Return (tag, value, next position) for a short-form TLV."""
    end = pos + 2 + data[pos + 1]
    return data[pos], data[pos + 2:end], end


class SNMPTests(unittest.TestCase):
    def query(self, value, error_status=0, raw=None, stale_first=False):
        agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        agent.bind(("127.0.0.1", 0))
        agent.settimeout(5)
        self.addCleanup(agent.close)

        def serve():
            request, peer = agent.recvfrom(4096)
            message = read(request)[1]
            _, _, pos = read(message)
            _, _, pos = read(message, pos)
            pdu = read(message, pos)[1]
            _, request_id, pos = read(pdu)
            _, _, pos = read(pdu, pos)
            _, _, pos = read(pdu, pos)
            oid_tlv = read(read(pdu, pos)[1])[1]
            oid_tlv = oid_tlv[: 2 + oid_tlv[1]]

            def reply(rid, val):
                bindings = tlv(0x30, tlv(0x30, oid_tlv + val))
                body = tlv(2, rid) + tlv(2, bytes([error_status])) + tlv(2, b"\x00") + bindings
                return tlv(0x30, tlv(2, b"\x01") + tlv(4, COMMUNITY.encode()) + tlv(0xA2, body))

            if stale_first:
                agent.sendto(reply(b"\x00" if request_id != b"\x00" else b"\x01", tlv(4, b"stale")), peer)
            agent.sendto(raw if raw is not None else reply(request_id, value), peer)

        threading.Thread(target=serve, daemon=True).start()
        return probes.snmp_get("127.0.0.1", OID, COMMUNITY, port=agent.getsockname()[1], timeout=1)

    def test_values(self):
        cases = [
            (tlv(0x04, b"PowerEdge R750"), "PowerEdge R750"),
            (tlv(0x04, b"UPS"), "UPS"),
            (tlv(0x04, b""), ""),
            (tlv(0x04, b"x" * 300), "x" * 300),
            (tlv(0x04, bytes.fromhex("001a2bffee01")), "00:1a:2b:ff:ee:01"),
            (tlv(0x02, b"\x03"), "3"),
            (tlv(0x02, b"\xff"), "-1"),
            (tlv(0x42, b"\x00\xff"), "255"),
            (tlv(0x40, bytes([192, 0, 2, 7])), "192.0.2.7"),
            (tlv(0x06, bytes.fromhex("2b06010401857d")), "1.3.6.1.4.1.765"),
        ]
        for value, expected in cases:
            with self.subTest(expected=expected[:20]):
                self.assertEqual(self.query(value), expected)

    def test_missing_oid_raises_without_leaking_community(self):
        for tag in (0x80, 0x81, 0x82):
            with self.subTest(tag=hex(tag)), self.assertRaises(probes.SNMPError) as ctx:
                self.query(tlv(tag, b""))
            self.assertNotIn(COMMUNITY, str(ctx.exception))

    def test_agent_error_raises(self):
        with self.assertRaisesRegex(probes.SNMPError, "error-status 5"):
            self.query(tlv(0x05, b""), error_status=5)

    def test_malformed_reply_raises(self):
        for raw in (b"", b"\x30", b"\x30\x7f\x02", b"not snmp"):
            with self.subTest(raw=raw), self.assertRaises(probes.SNMPError):
                self.query(b"", raw=raw)

    def test_reply_to_another_request_is_ignored(self):
        self.assertEqual(self.query(tlv(4, b"fresh"), stale_first=True), "fresh")

    def test_no_reply_returns_none(self):
        silent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(silent.close)
        silent.bind(("127.0.0.1", 0))
        self.assertIsNone(probes.snmp_get("127.0.0.1", OID, port=silent.getsockname()[1], timeout=0.2))


if __name__ == "__main__":
    unittest.main()
