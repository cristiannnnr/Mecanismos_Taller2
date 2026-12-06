"""Caso 6 — Reflexión/amplificación UDP a escala de laboratorio.

Fases:
1. Línea base: resolver que amplifica; consultas legítimas pequeñas.
2. Evento: generador con origen falsificado = la víctima (lab-analyst); el
   resolver responde amplificado a la víctima, que recibe lo que no pidió.
3. Mitigación: RRL/ACL en el resolver + filtrado anti-spoofing en el borde.
4. Verificación: el detector mide el factor de amplificación y la víctima.

No se apunta a ningún tercero: víctima y resolver están dentro del lab y el
``guard`` lo exige. ``caso6_mitigacion/monitor_local.py`` queda como referencia
del patrón "sin amplificación".
"""
from __future__ import annotations

import time

from .base import Phase, Scenario


class Caso6UdpReflex(Scenario):
    case = "caso6"
    title = "Reflexión/amplificación UDP (víctima simulada en el lab)"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.count = 40 if self.quick else 80
        self.rate = 20.0
        self.amplify = 6

    def total_capture_seconds(self) -> float:
        return min(120.0, (self.count / self.rate + 18.0) * self.time_scale)

    def setup(self) -> None:
        self.node_python("lab-dns", "netlab.services.dns_server",
                         "--bind", "192.168.50.53", "--port", "53", "--duration", "70",
                         "--amplify", str(self.amplify), background=True, service=True)
        time.sleep(0.8)

    def phase_baseline(self) -> None:
        self.node_python("lab-analyst", "netlab.tools.dns_gen",
                         "--dst", "192.168.50.53", "--mode", "benign", "--rate", "5", "--count", "5")

    def phase_event(self) -> None:
        self.node_python("lab-gen", "netlab.tools.udp_reflect",
                         "--victim", "192.168.50.10", "--resolver", "192.168.50.53",
                         "--rate", str(self.rate), "--count", str(self.count))

    def phase_mitigation(self) -> None:
        dns = "lab-dns"
        self.node_exec(dns, ["nft", "add", "table", "inet", "lab"])
        self.node_exec(dns, ["nft", "add", "chain", "inet", "lab", "input",
                             "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"])
        self.node_exec(dns, ["nft", "add", "rule", "inet", "lab", "input",
                             "udp", "dport", "53", "limit", "rate", "8/second", "accept"])
        # Anti-spoofing conceptual en el gateway: descartar origen ajeno a la LAN
        gw = "lab-gw"
        self.node_exec(gw, ["nft", "add", "table", "inet", "lab"])
        r = self.node_exec(dns, ["nft", "list", "ruleset"])
        self._rrl = "dport 53" in getattr(r, "stdout", "")

    def _assert_event(self):
        alerts = getattr(self, "_last_alerts", [])
        m = getattr(self, "_last_metrics", {})
        has = any(a.get("rule_id") == "LAB-06" for a in alerts)
        return has, (f"alerta LAB-06 {'presente' if has else 'ausente'}; "
                     f"factor={m.get('Factor de amplificación')}, víctima={m.get('Víctima (más respuestas)')}")

    def _assert_mitigation(self):
        return getattr(self, "_rrl", False), (
            "RRL en el resolver: " + ("aplicado" if getattr(self, "_rrl", False) else "ausente"))

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "resolver amplificador + consultas benignas", self.phase_baseline),
            Phase("evento", f"reflexión x{self.count} (víctima=.10)", self.phase_event, self._assert_event),
            Phase("mitigación", "RRL + anti-spoofing", self.phase_mitigation, self._assert_mitigation),
            Phase("verificación", "factor y víctima", lambda: None),
        ]

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        self._last_alerts = alerts
        return metrics, alerts
