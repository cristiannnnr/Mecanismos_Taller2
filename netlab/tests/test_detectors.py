"""Task 4 — los detectores reproducen las cifras verificadas del informe v2."""
from __future__ import annotations

import unittest

from ..core.events import Event
from ..core.replay import collect_events
from ..detect import detector_for
from ..detect.base import shannon_entropy
from .util import evidence_available


def _run(case):
    det = detector_for(case)
    for ev in collect_events(case):
        det.feed(ev)
    det.finalize()
    return det


class TestGoldenMetrics(unittest.TestCase):
    def test_caso1(self):
        if not evidence_available("caso1"):
            self.skipTest("falta caso1")
        m = _run("caso1").metrics()
        self.assertEqual(m["SYN (sin ACK)"], 3847)
        self.assertEqual(m["SYN/ACK"], 42)
        self.assertEqual(m["ACK final"], 0)
        self.assertEqual(m["IP origen distintas"], 3752)

    def test_caso2(self):
        if not evidence_available("caso2"):
            self.skipTest("falta caso2")
        d = _run("caso2")
        m = d.metrics()
        self.assertEqual(m["Consultas DNS"], 847)
        self.assertAlmostEqual(d._ent_mean, 4.35, delta=0.05)
        self.assertAlmostEqual(d._len_mean, 36.5, delta=0.5)

    def test_caso5(self):
        if not evidence_available("caso5"):
            self.skipTest("falta caso5")
        m = _run("caso5").metrics()
        self.assertEqual(m["Sesiones handshake+RST"], 234)
        self.assertEqual(m["RST con seq válido"], "234 de 234")
        self.assertEqual(m["Cierres con FIN"], 0)

    def test_caso7(self):
        if not evidence_available("caso7"):
            self.skipTest("falta caso7")
        m = _run("caso7").metrics()
        self.assertEqual(m["Echo Request (tipo 8)"], 3375)
        self.assertEqual(m["Echo Reply (tipo 0)"], 0)
        self.assertEqual(m["Tamaño de payload"], {1472: 3375})

    def test_caso8(self):
        if not evidence_available("caso8"):
            self.skipTest("falta caso8")
        m = _run("caso8").metrics()
        self.assertEqual(m["SYN enviados"], 65535)
        self.assertEqual(m["RST/ACK (cerrado)"], 65528)
        self.assertEqual(m["Puertos abiertos"], [21, 22, 80, 443, 3306, 8080, 8443])


class TestAlerts(unittest.TestCase):
    def test_caso1_alerts(self):
        if not evidence_available("caso1"):
            self.skipTest("falta caso1")
        alerts = _run("caso1").alerts()
        self.assertTrue(any(a.rule_id == "LAB-01" for a in alerts))
        self.assertTrue(all(a.requires_human_review for a in alerts))

    def test_caso8_alerts(self):
        if not evidence_available("caso8"):
            self.skipTest("falta caso8")
        alerts = _run("caso8").alerts()
        self.assertTrue(any(a.rule_id == "LAB-08" for a in alerts))


class TestNegativeBenign(unittest.TestCase):
    """Tráfico benigno no debe disparar alertas."""

    def _benign_tcp(self):
        # Un handshake completo normal: SYN, SYN/ACK, ACK, datos, FIN.
        evs = []
        evs.append(Event(1, 0.0, 74, proto="TCP", ip_src="192.168.50.10", ip_dst="192.168.50.20",
                         sport=40000, dport=443, flags=0x02))
        evs.append(Event(2, 0.01, 74, proto="TCP", ip_src="192.168.50.20", ip_dst="192.168.50.10",
                         sport=443, dport=40000, flags=0x12))
        evs.append(Event(3, 0.02, 66, proto="TCP", ip_src="192.168.50.10", ip_dst="192.168.50.20",
                         sport=40000, dport=443, flags=0x10))
        return evs

    def test_caso1_benign_no_alert(self):
        det = detector_for("caso1")
        for ev in self._benign_tcp():
            det.feed(ev)
        det.finalize()
        self.assertEqual(det.alerts(), [])

    def test_caso8_benign_no_alert(self):
        det = detector_for("caso8")
        for ev in self._benign_tcp():
            det.feed(ev)
        det.finalize()
        self.assertEqual(det.alerts(), [])

    def test_caso6_standard_ntp_exchange_is_not_reflection(self):
        det = detector_for("caso6")
        det.feed(Event(1, 0.0, 90, proto="UDP", ip_src="192.168.50.10",
                       ip_dst="192.168.50.53", sport=40000, dport=123, payload_len=48))
        det.feed(Event(2, 0.01, 90, proto="UDP", ip_src="192.168.50.53",
                       ip_dst="192.168.50.10", sport=123, dport=40000, payload_len=48))
        det.finalize()

        metrics = det.metrics()
        self.assertEqual(metrics["Solicitudes NTP/123"], 1)
        self.assertEqual(metrics["Respuestas NTP/123"], 1)
        self.assertEqual(metrics["Factor NTP UDP"], "1.00x")
        self.assertEqual(det.alerts(), [])


class TestEntropy(unittest.TestCase):
    def test_entropy_bounds(self):
        self.assertAlmostEqual(shannon_entropy(b"\x00" * 100), 0.0)
        self.assertAlmostEqual(shannon_entropy(bytes(range(256))), 8.0)


if __name__ == "__main__":
    unittest.main()
