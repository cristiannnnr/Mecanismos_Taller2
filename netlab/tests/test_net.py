"""Task 2 — el kit de paquetes coincide con analizar_pcaps.parse y round-trips."""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

from .. import config
from ..net import (
    PcapReader, build_dns_query, build_icmp_echo, build_tcp, build_udp, decode, pcap_sha256,
)
from ..net.packet import ICMPSeg, TCPSeg, UDPSeg, parse_dns_question
from .util import evidence_available

_REPO = config.REPO_ROOT


def _load_analizar():
    spec = importlib.util.spec_from_file_location("analizar_pcaps", _REPO / "analizar_pcaps.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestParserAgainstAnalizar(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.analizar = _load_analizar()

    def _compare_case(self, case: str):
        if not evidence_available(case):
            self.skipTest(f"falta {case}")
        path = config.EVIDENCIAS / config.GOLDEN[case]["pcap"]
        with PcapReader(path) as reader:
            for i, pkt in enumerate(reader):
                if i >= 500:  # muestra suficiente y rápida
                    break
                mine = decode(pkt.data)
                ref = self.analizar.parse(pkt.data)
                self.assertEqual(mine.ip.src, ref["src"])
                self.assertEqual(mine.ip.dst, ref["dst"])
                self.assertEqual(mine.ip.proto, ref["proto"])
                self.assertEqual(mine.ip.ttl, ref["ttl"])
                l4 = mine.ip.l4
                if isinstance(l4, TCPSeg):
                    self.assertEqual(l4.sport, ref["sport"])
                    self.assertEqual(l4.dport, ref["dport"])
                    self.assertEqual(l4.seq, ref["seq"])
                    self.assertEqual(l4.flags, ref["flags"])
                    self.assertEqual(l4.win, ref["win"])
                    self.assertEqual(l4.payload, ref["payload"])
                elif isinstance(l4, UDPSeg):
                    self.assertEqual(l4.sport, ref["sport"])
                    self.assertEqual(l4.dport, ref["dport"])
                    self.assertEqual(l4.payload, ref["payload"])
                elif isinstance(l4, ICMPSeg):
                    self.assertEqual(l4.itype, ref["itype"])
                    self.assertEqual(l4.icmpid, ref["icmpid"])
                    self.assertEqual(l4.icmpseq, ref["icmpseq"])

    def test_caso1(self): self._compare_case("caso1")
    def test_caso2(self): self._compare_case("caso2")
    def test_caso5(self): self._compare_case("caso5")
    def test_caso7(self): self._compare_case("caso7")
    def test_caso8(self): self._compare_case("caso8")


class TestBuildRoundTrip(unittest.TestCase):
    def test_tcp_roundtrip(self):
        ip = build_tcp("192.168.50.100", "192.168.50.20", 40000, 80, seq=12345, flags=0x02, win=8192)
        frame = decode(b"\x02\xaa\x00\x00\x00\x14" + b"\x02\xaa\x00\x00\x00\x64" + b"\x08\x00" + ip)
        l4 = frame.ip.l4
        self.assertIsInstance(l4, TCPSeg)
        self.assertEqual(l4.sport, 40000)
        self.assertEqual(l4.dport, 80)
        self.assertEqual(l4.seq, 12345)
        self.assertEqual(l4.flags, 0x02)
        self.assertEqual(frame.ip.src, "192.168.50.100")

    def test_udp_roundtrip(self):
        ip = build_udp("192.168.50.10", "192.168.50.53", 5555, 53, b"hola")
        frame = decode(b"\x02\xaa\x00\x00\x00\x35\x02\xaa\x00\x00\x00\x0a\x08\x00" + ip)
        l4 = frame.ip.l4
        self.assertIsInstance(l4, UDPSeg)
        self.assertEqual(l4.payload, b"hola")

    def test_icmp_roundtrip(self):
        ip = build_icmp_echo("192.168.50.100", "192.168.50.20", icmp_id=0x1337, seq=7, payload=b"\x07" * 100)
        frame = decode(b"\x02\xaa\x00\x00\x00\x14\x02\xaa\x00\x00\x00\x64\x08\x00" + ip)
        l4 = frame.ip.l4
        self.assertIsInstance(l4, ICMPSeg)
        self.assertEqual(l4.itype, 8)
        self.assertEqual(l4.icmpseq, 7)
        self.assertEqual(len(l4.payload), 100)

    def test_dns_query_build(self):
        ip = build_dns_query("192.168.50.10", "192.168.50.53", 6000, "www.lab.internal", "A")
        frame = decode(b"\x02\xaa\x00\x00\x00\x35\x02\xaa\x00\x00\x00\x0a\x08\x00" + ip)
        q = parse_dns_question(frame.ip.l4.payload)
        self.assertEqual(q.name, "www.lab.internal")
        self.assertEqual(q.qtype, 1)


class TestSha256(unittest.TestCase):
    def test_caso1_hash_matches_golden(self):
        if not evidence_available("caso1"):
            self.skipTest("falta caso1")
        path = config.EVIDENCIAS / config.GOLDEN["caso1"]["pcap"]
        self.assertEqual(pcap_sha256(path), config.GOLDEN["caso1"]["sha256"])


if __name__ == "__main__":
    unittest.main()
