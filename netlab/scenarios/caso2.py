"""Caso 2 — DNS tunneling contra un resolver real de laboratorio.

Fases:
1. Línea base: resolver DNS activo; consultas benignas (nombres cortos tipo A).
2. Evento: consultas TXT con etiquetas Base64 largas y de alta entropía bajo un
   único dominio base (patrón de exfiltración del informe).
3. Mitigación: ``nft`` limita la tasa de UDP/53 en el resolver (RRL) y se fuerza
   el resolver autorizado.
4. Verificación: el detector mide longitud, entropía, tasa y proporción TXT.
"""
from __future__ import annotations

import time

from .base import Phase, Scenario


class Caso2DnsTunnel(Scenario):
    case = "caso2"
    title = "DNS tunneling: etiquetas Base64 de alta entropía"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.tunnel_count = 30 if self.quick else 60
        self.benign_count = 6 if self.quick else 15
        self.rate = 7.0

    def total_capture_seconds(self) -> float:
        return min(120.0, (self.tunnel_count / self.rate + 20.0) * self.time_scale)

    def setup(self) -> None:
        self.node_python("lab-dns", "netlab.services.dns_server",
                         "--bind", "192.168.50.53", "--port", "53", "--duration", "70",
                         background=True, service=True)
        time.sleep(0.8)

    def phase_baseline(self) -> None:
        self.node_python("lab-analyst", "netlab.tools.dns_gen",
                         "--dst", "192.168.50.53", "--mode", "benign",
                         "--rate", "5", "--count", str(self.benign_count))

    def phase_event(self) -> None:
        self.node_python("lab-analyst", "netlab.tools.dns_gen",
                         "--dst", "192.168.50.53", "--mode", "tunnel",
                         "--rate", str(self.rate), "--count", str(self.tunnel_count))

    def phase_mitigation(self) -> None:
        dns = "lab-dns"
        self.node_exec(dns, ["nft", "add", "table", "inet", "lab"])
        self.node_exec(dns, ["nft", "add", "chain", "inet", "lab", "input",
                             "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"])
        self.node_exec(dns, ["nft", "add", "rule", "inet", "lab", "input",
                             "udp", "dport", "53", "limit", "rate", "5/second", "accept"])
        r = self.node_exec(dns, ["nft", "list", "ruleset"])
        self._rrl = "dport 53" in getattr(r, "stdout", "")

    def _assert_event(self):
        alerts = getattr(self, "_last_alerts", [])
        m = getattr(self, "_last_metrics", {})
        has = any(a.get("rule_id") == "LAB-02" for a in alerts)
        return has, (f"alerta LAB-02 {'presente' if has else 'ausente'}; "
                     f"consultas={m.get('Consultas DNS')}, TXT={m.get('Proporción TXT')}, "
                     f"{m.get('Entropía etiqueta','')}")

    def _assert_mitigation(self):
        return getattr(self, "_rrl", False), (
            "límite de tasa UDP/53 (RRL) en el resolver: " + ("aplicado" if getattr(self, "_rrl", False) else "ausente"))

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "resolver + consultas benignas", self.phase_baseline),
            Phase("evento", f"túnel DNS: {self.tunnel_count} TXT Base64", self.phase_event, self._assert_event),
            Phase("mitigación", "nft RRL en UDP/53", self.phase_mitigation, self._assert_mitigation),
            Phase("verificación", "firma: longitud, entropía, TXT", lambda: None),
        ]

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        self._last_alerts = alerts
        return metrics, alerts
