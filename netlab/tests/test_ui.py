"""Task 5 — panel web: REST, esquema del WebSocket, filtrado y carga."""
from __future__ import annotations

import time
import unittest

from ..core.events import Event
from ..ui.server import create_app
from ..ui.state import PanelState


def _syn(n, ts):
    return Event(n=n, ts=ts, length=60, proto="TCP", ip_src="10.0.0.1", ip_dst="192.168.50.20",
                 sport=40000 + (n % 1000), dport=80, flags=0x02, flag_names="SYN")


def _ack(n, ts):
    return Event(n=n, ts=ts, length=60, proto="TCP", ip_src="192.168.50.10", ip_dst="192.168.50.20",
                 sport=5000, dport=80, flags=0x10, flag_names="ACK")


class TestRest(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        self.state = PanelState()
        self.client = TestClient(create_app(self.state))

    def test_index(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("netlab", r.text)

    def test_state(self):
        r = self.client.get("/api/state")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        for key in ("seq", "phase", "alerts", "metrics", "chart", "meta", "capture"):
            self.assertIn(key, data)

    def test_doc(self):
        r = self.client.get("/api/doc/caso1")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(len(r.text) > 0)


class TestWebSocket(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        self.state = PanelState()
        for i in range(1, 201):
            self.state.add_event(_syn(i, i * 0.001))
        self.state.add_event(_ack(201, 0.3))
        self.client = TestClient(create_app(self.state))

    def test_tick_schema_and_filter(self):
        with self.client.websocket_connect("/ws") as ws:
            first = ws.receive_json()
            self.assertEqual(first["type"], "tick")
            self.assertIn("packets", first)
            # aplicar filtro SYN-only
            ws.send_json({"type": "filter", "value": "tcp.flags.syn==1 && tcp.flags.ack==0"})
            saw_ack_ok = False
            syn_only = True
            for _ in range(10):
                m = ws.receive_json()
                if m.get("type") == "filter_ok":
                    saw_ack_ok = True
                    continue
                for p in m.get("packets", []):
                    if p["flags"] != 0x02:
                        syn_only = False
            self.assertTrue(saw_ack_ok)
            self.assertTrue(syn_only)

    def test_invalid_filter_reports_error(self):
        with self.client.websocket_connect("/ws") as ws:
            ws.receive_json()
            ws.send_json({"type": "filter", "value": "ip.src =="})
            saw_err = False
            for _ in range(10):
                m = ws.receive_json()
                if m.get("type") == "filter_err":
                    saw_err = True
                    break
            self.assertTrue(saw_err)


class TestLoad(unittest.TestCase):
    def test_5000_events_no_loss_in_counters(self):
        state = PanelState()
        t = time.perf_counter()
        for i in range(1, 5001):
            state.add_event(_syn(i, i * 0.0002))
        elapsed = time.perf_counter() - t
        self.assertEqual(state.seq, 5000)
        # los contadores por segundo deben sumar 5000 (sin pérdida)
        total = sum(sum(c.values()) for c in state.per_second.values())
        # _all se cuenta aparte de TCP; contamos solo TCP
        tcp_total = sum(c.get("TCP", 0) for c in state.per_second.values())
        self.assertEqual(tcp_total, 5000)
        self.assertLess(elapsed, 2.0, f"ingesta demasiado lenta: {elapsed:.2f}s")


if __name__ == "__main__":
    unittest.main()
