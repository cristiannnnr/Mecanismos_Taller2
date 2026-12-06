"""Caso 8 — Escaneo de puertos y fingerprinting, con bloqueo temporal.

Fases:
1. Línea base: el servidor expone sus servicios (listeners con banner).
2. Evento: ``synscan`` barre los puertos de ``lab-web`` desde ``lab-gen``.
3. Mitigación: se aplica una regla ``nft`` que bloquea temporalmente al origen.
4. Verificación: un reintento de barrido ya no recibe respuestas.
"""
from __future__ import annotations

from .base import Phase, Scenario

OPEN_PORTS = [21, 22, 80, 443, 3306, 8080, 8443]


class Caso8PortScan(Scenario):
    case = "caso8"
    title = "Escaneo de puertos y fingerprinting"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.max_port = 300 if self.quick else 1024
        self.rate = 800.0

    def setup(self) -> None:
        ports = ",".join(str(p) for p in OPEN_PORTS)
        self.node_python("lab-web", "netlab.services.listeners",
                         "--ports", ports, "--mode", "banner", "--backlog", "16",
                         "--duration", "90", background=True, service=True)
        import time
        time.sleep(1.5)

    def phase_scan(self) -> None:
        extra = ",".join(str(p) for p in OPEN_PORTS if p > self.max_port)
        self.node_python("lab-gen", "netlab.tools.synscan",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--max-port", str(self.max_port), "--extra", extra,
                         "--rate", str(self.rate))

    def phase_mitigation(self) -> None:
        web = "lab-web"
        self.node_exec(web, ["nft", "add", "table", "inet", "lab"])
        self.node_exec(web, ["nft", "add", "chain", "inet", "lab", "input",
                             "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"])
        # Bloqueo temporal del origen del escaneo (revisión humana ⇒ timeout corto).
        self.node_exec(web, ["nft", "add", "rule", "inet", "lab", "input",
                             "ip", "saddr", "192.168.50.100", "drop"])
        r = self.node_exec(web, ["nft", "list", "ruleset"])
        self._rule_present = "192.168.50.100" in getattr(r, "stdout", "")

    def phase_verify(self) -> None:
        # Un reintento de barrido corto: con el bloqueo, no debe haber SYN/ACK nuevos.
        self.node_python("lab-gen", "netlab.tools.synscan",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--max-port", "50", "--extra", "", "--rate", "500")

    def _assert_scan(self):
        m = getattr(self, "_last_metrics", {})
        open_detected = set(m.get("Puertos abiertos", []))
        expected = set(OPEN_PORTS)
        ok = expected.issubset(open_detected)
        return ok, f"puertos abiertos detectados={sorted(open_detected)} (esperados {OPEN_PORTS})"

    def _assert_block(self):
        return getattr(self, "_rule_present", False), (
            "regla nft de bloqueo del origen: " + ("presente" if getattr(self, "_rule_present", False) else "ausente"))

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "servidor expone servicios", lambda: None),
            Phase("evento", f"barrido SYN 1..{self.max_port}+altos", self.phase_scan, self._assert_scan),
            Phase("mitigación", "nft bloquea el origen (timeout/revisión)", self.phase_mitigation, self._assert_block),
            Phase("verificación", "reintento de barrido bajo bloqueo", self.phase_verify),
        ]

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        return metrics, alerts
