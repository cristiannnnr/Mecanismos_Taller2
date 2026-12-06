"""Estado compartido del panel: buffer de eventos, contadores, alertas y fases.

Lo alimentan tanto la reproducción de PCAP (Task 5) como el agente de captura
en vivo (Task 7). El servidor web lo lee para servir el panel y el WebSocket.
"""
from __future__ import annotations

import collections
import time
from dataclasses import dataclass, field
from typing import Any

from ..core.events import Event


@dataclass
class Phase:
    name: str = "inactivo"
    index: int = 0
    total: int = 0
    note: str = ""


class PanelState:
    """Estado en memoria del panel, con un buffer acotado de eventos recientes."""

    def __init__(self, maxlen: int = 5000) -> None:
        self.events: collections.deque[Event] = collections.deque(maxlen=maxlen)
        self.seq = 0                    # contador monótono de eventos vistos
        self.per_second: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
        self.proto_totals: collections.Counter = collections.Counter()
        self.alerts: list[dict[str, Any]] = []
        self.metrics: dict[str, Any] = {}
        self.phase = Phase()
        self.meta: dict[str, Any] = {"case": None, "title": "netlab", "filters": [],
                                     "doc": "", "wireshark": [], "started": time.time()}
        self.capture_stats: dict[str, Any] = {"dropped": 0, "seen": 0, "pps": 0}
        self._t0: float | None = None

    # ── Ingesta ────────────────────────────────────────────────────────────────
    def add_event(self, ev: Event) -> None:
        self.seq += 1
        ev.n = self.seq
        if self._t0 is None:
            self._t0 = ev.ts
        self.events.append(ev)
        sec = int(ev.ts)
        self.per_second[sec][ev.proto] += 1
        self.per_second[sec]["_all"] += 1
        self.proto_totals[ev.proto] += 1
        # podar contadores viejos (mantener ~180 s)
        if len(self.per_second) > 240:
            oldest = min(self.per_second)
            del self.per_second[oldest]

    def add_alert(self, alert: dict[str, Any]) -> None:
        alert = dict(alert)
        alert.setdefault("wall", time.strftime("%H:%M:%S"))
        self.alerts.append(alert)

    def set_metrics(self, metrics: dict[str, Any]) -> None:
        self.metrics = {k: _jsonable(v) for k, v in metrics.items()}

    def set_phase(self, name: str, index: int = 0, total: int = 0, note: str = "") -> None:
        self.phase = Phase(name, index, total, note)

    def set_meta(self, **kw) -> None:
        self.meta.update(kw)

    def set_capture_stats(self, **kw) -> None:
        self.capture_stats.update(kw)

    # ── Lectura para el WebSocket ───────────────────────────────────────────────
    def chart_series(self, width: int = 60) -> dict[str, Any]:
        """Serie de los últimos ``width`` segundos por protocolo (para canvas)."""
        if not self.per_second:
            return {"seconds": [], "series": {}}
        last = max(self.per_second)
        secs = list(range(max(0, last - width + 1), last + 1))
        protos = [p for p, _ in self.proto_totals.most_common(5)]
        series = {p: [self.per_second.get(s, {}).get(p, 0) for s in secs] for p in protos}
        series["_all"] = [self.per_second.get(s, {}).get("_all", 0) for s in secs]
        return {"seconds": secs, "series": series}

    def events_since(self, cursor: int, predicate, limit: int = 300) -> list[dict[str, Any]]:
        out = []
        for ev in self.events:
            if ev.n <= cursor:
                continue
            if predicate(ev):
                out.append(ev.to_json())
                if len(out) >= limit:
                    break
        return out

    def snapshot(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "phase": {"name": self.phase.name, "index": self.phase.index,
                      "total": self.phase.total, "note": self.phase.note},
            "alerts": self.alerts[-50:],
            "metrics": self.metrics,
            "proto_totals": dict(self.proto_totals),
            "chart": self.chart_series(),
            "capture": self.capture_stats,
            "meta": {k: self.meta[k] for k in ("case", "title", "filters", "wireshark")},
        }


def _jsonable(v: Any) -> Any:
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_jsonable(x) for x in v]
    return str(v)
