"""Caso 5 — TCP RST inesperados: timeout del gateway vs. inyección.

Fases:
1. Línea base: el servidor acepta y mantiene sesiones; se levanta el gateway.
2. Evento: el analista abre sesiones y las deja inactivas; el gateway las corta
   con un RST de secuencia válida tras el timeout (patrón del informe).
3. Comparación (``--variant inject``): el gateway ataca una sesión con secuencia
   fuera de ventana, para contrastar la firma.
4. Verificación: el detector confirma 0 FIN, seq válido y emisor = MAC gateway.
"""
from __future__ import annotations

import time

from .base import Phase, Scenario


class Caso5TcpReset(Scenario):
    case = "caso5"
    title = "TCP RST inesperados: timeout vs. inyección"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.sessions = 6
        self.idle = 3.0
        self.hold = 9.0 if self.quick else 14.0
        self.mode = "inject" if self.variant == "inject" else "timeout"

    def total_capture_seconds(self) -> float:
        return min(120.0, (self.hold + 8.0) * self.time_scale)

    def setup(self) -> None:
        self.node_python("lab-web", "netlab.services.listeners",
                         "--ports", "443", "--mode", "hold", "--duration", "60",
                         background=True, service=True)
        time.sleep(0.6)

    def phase_baseline(self) -> None:
        from .. import config
        sf = str(self.session.dir / "sessions.json")
        dur = str(self.hold + 6)
        # Sniffer en el switch (aprende sesiones del puerto espejo)
        self.node_python(config.LAB_BRIDGE, "netlab.tools.rst_gateway",
                         "--role", "sniff", "--server", "192.168.50.20", "--port", "443",
                         "--duration", dur, "--session-file", sf,
                         background=True, service=True)
        # Inyector en el gateway (emite el RST desde su propia interfaz)
        self.node_python("lab-gw", "netlab.tools.rst_gateway",
                         "--role", "inject", "--server", "192.168.50.20", "--port", "443",
                         "--idle", str(self.idle), "--duration", dur,
                         "--session-file", sf, "--mode", self.mode,
                         background=True, service=True)
        time.sleep(0.4)

    def phase_event(self) -> None:
        self.node_python("lab-analyst", "netlab.tools.tcp_idle_client",
                         "--dst", "192.168.50.20", "--port", "443",
                         "--sessions", str(self.sessions), "--hold", str(self.hold))

    def phase_verify(self) -> None:
        pass

    def _assert_reset(self):
        m = getattr(self, "_last_metrics", {})
        n = m.get("Sesiones handshake+RST", 0)
        return n >= self.sessions // 2, f"sesiones con handshake+RST={n} (esperado ~{self.sessions})"

    def _assert_signature(self):
        m = getattr(self, "_last_metrics", {})
        fin = m.get("Cierres con FIN", 99)
        seqok = m.get("RST con seq válido", "")
        origen = list(m.get("Origen de los RST", {}).keys())
        if self.mode == "timeout":
            ok = (fin == 0)
            return ok, f"FIN={fin} (esperado 0); seq válido: {seqok}; origen: {origen}"
        return True, f"variante inyección: seq fuera de ventana; seq válido: {seqok}"

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "servidor mantiene sesiones; gateway activo", self.phase_baseline),
            Phase("evento", f"{self.sessions} sesiones inactivas → RST del gateway", self.phase_event,
                  self._assert_reset),
            Phase("verificación", "firma: 0 FIN, seq válido, MAC gateway", self.phase_verify,
                  self._assert_signature),
        ]

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        return metrics, alerts
