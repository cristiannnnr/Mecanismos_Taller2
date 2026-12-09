"""Task 3 — el motor de filtros reproduce los conteos del informe."""
from __future__ import annotations

import unittest

from ..core.events import Event
from ..core.filters import FilterError, compile_filter
from ..core.replay import collect_events
from .util import evidence_available


def _ev(**kw) -> Event:
    base = dict(n=1, ts=0.0, length=60)
    base.update(kw)
    return Event(**base)


class TestFilterSemantics(unittest.TestCase):
    def test_tcp_flags(self):
        syn = _ev(proto="TCP", flags=0x02)
        synack = _ev(proto="TCP", flags=0x12)
        f = compile_filter("tcp.flags.syn==1 && tcp.flags.ack==0")
        self.assertTrue(f.matches(syn))
        self.assertFalse(f.matches(synack))

    def test_ip_addr_either_side(self):
        ev = _ev(proto="TCP", ip_src="192.168.50.10", ip_dst="192.168.50.20", flags=0x10)
        self.assertTrue(compile_filter("ip.addr==192.168.50.20").matches(ev))
        self.assertTrue(compile_filter("ip.addr==192.168.50.10").matches(ev))
        self.assertFalse(compile_filter("ip.addr==192.168.50.99").matches(ev))

    def test_boolean_and_parens(self):
        ev = _ev(proto="UDP", ip_src="192.168.50.10", ip_dst="192.168.50.53", sport=5000, dport=53, is_dns=True)
        self.assertTrue(compile_filter("udp.port==53 && dns").matches(ev))
        self.assertTrue(compile_filter("(udp.port==53) && (ip.src==192.168.50.10)").matches(ev))
        self.assertFalse(compile_filter("udp.port==53 && !dns").matches(ev))

    def test_ntp_request_and_response_filters(self):
        request = _ev(proto="UDP", sport=40000, dport=123, payload_len=48)
        response = _ev(proto="UDP", sport=123, dport=40000, payload_len=48)
        self.assertTrue(compile_filter("udp.dstport==123").matches(request))
        self.assertTrue(compile_filter("udp.srcport==123").matches(response))

    def test_ntp_stage_filters_separate_the_phases(self):
        baseline_request = _ev(proto="UDP", sport=51231, dport=123)
        load_request = _ev(proto="UDP", sport=51232, dport=123)
        baseline_filter = compile_filter(
            "udp.port==123 && (udp.srcport==51231 || udp.dstport==51231)"
        )
        load_filter = compile_filter(
            "udp.port==123 && (udp.srcport==51232 || udp.dstport==51232)"
        )
        self.assertTrue(baseline_filter.matches(baseline_request))
        self.assertFalse(baseline_filter.matches(load_request))
        self.assertTrue(load_filter.matches(load_request))
        self.assertFalse(load_filter.matches(baseline_request))

    def test_contains(self):
        ev = _ev(proto="UDP", is_dns=True, dns_qname="dGVzdA.exfil-test.lab.internal", dns_qtype=16)
        self.assertTrue(compile_filter('dns.qry.name contains "exfil-test"').matches(ev))
        self.assertFalse(compile_filter('dns.qry.name contains "ejemplo.com"').matches(ev))

    def test_not_and_or(self):
        icmp = _ev(proto="ICMP", icmp_type=8)
        self.assertTrue(compile_filter("icmp.type==8 || tcp").matches(icmp))
        self.assertTrue(compile_filter("not tcp").matches(icmp))

    def test_empty_matches_all(self):
        self.assertTrue(compile_filter("").matches(_ev()))

    def test_syntax_error(self):
        with self.assertRaises(FilterError):
            compile_filter("ip.src == ")


class TestFilterCountsOnEvidence(unittest.TestCase):
    def _count(self, case, expr):
        if not evidence_available(case):
            self.skipTest(f"falta {case}")
        evs = collect_events(case)
        f = compile_filter(expr)
        return sum(1 for e in evs if f.matches(e))

    def test_caso1_syn(self):
        self.assertEqual(self._count("caso1", "tcp.flags.syn==1 && tcp.flags.ack==0"), 3847)

    def test_caso5_rst(self):
        self.assertEqual(self._count("caso5", "tcp.flags.reset==1"), 234)

    def test_caso7_echo(self):
        self.assertEqual(self._count("caso7", "icmp.type==8"), 3375)

    def test_caso8_synack(self):
        self.assertEqual(self._count("caso8", "tcp.flags.syn==1 && tcp.flags.ack==1"), 7)


if __name__ == "__main__":
    unittest.main()
