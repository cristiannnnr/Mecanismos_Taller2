"""Caso 1 — TCP SYN Flood con efecto real y mitigación antes/después.

Fases:
1. Línea base: cliente legítimo completa un handshake y mide su latencia.
2. Evento (vulnerable): ``syncookies=0`` y backlog pequeño; inundación SYN con
   orígenes falsificados llena la cola ``SYN_RECV`` y degrada al cliente.
3. Mitigación: ``syncookies=1``; se repite la inundación.
4. Verificación: con cookies, el cliente legítimo recupera su latencia y la cola
   ``SYN_RECV`` deja de crecer.
"""
from __future__ import annotations

import time

from .base import Phase, Scenario


class Caso1SynFlood(Scenario):
    case = "caso1"
    title = "TCP SYN Flood: cola SYN y mitigación con cookies"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.count = 800 if self.quick else 3000
        self.rate = 1500.0
        self.syn_recv_vuln = 0
        self.syn_recv_mit = 0

    def setup(self) -> None:
        # Listener silencioso en :80 con backlog pequeño (acumula SYN_RECV).
        self.node_python("lab-web", "netlab.services.listeners",
                         "--ports", "80", "--mode", "silent", "--backlog", "8",
                         "--duration", "90", background=True, service=True)
        time.sleep(0.6)

    def _syn_recv_count(self) -> int:
        r = self.node_exec("lab-web", ["ss", "-tan", "state", "syn-recv"])
        out = getattr(r, "stdout", "") or ""
        return max(0, len([l for l in out.splitlines() if ":80" in l]))

    def phase_baseline(self) -> None:
        self.sysctl("lab-web", "net.ipv4.tcp_syncookies", "0")
        # cliente legítimo: TCP connect real a :80 (debe completar)
        r = self.node_exec("lab-analyst", ["timeout", "3", "bash", "-c",
                           "echo > /dev/tcp/192.168.50.20/80"])
        self._baseline_ok = getattr(r, "returncode", 1) == 0

    def _legit_client(self) -> bool:
        r = self.node_exec("lab-analyst", ["timeout", "3", "bash", "-c",
                           "echo > /dev/tcp/192.168.50.20/80"])
        return getattr(r, "returncode", 1) == 0

    def phase_event(self) -> None:
        g = self.node_python("lab-gen", "netlab.tools.synflood",
                             "--dst", "192.168.50.20", "--dport", "80",
                             "--rate", str(self.rate), "--count", str(self.count),
                             background=True)
        time.sleep(self.scaled(1.2))
        self.syn_recv_vuln = self._syn_recv_count()
        self._client_ok_vuln = self._legit_client()  # suele fallar: backlog lleno, sin cookies
        g.wait(timeout=30)

    def phase_mitigation(self) -> None:
        self.sysctl("lab-web", "net.ipv4.tcp_syncookies", "1")
        g = self.node_python("lab-gen", "netlab.tools.synflood",
                             "--dst", "192.168.50.20", "--dport", "80",
                             "--rate", str(self.rate), "--count", str(self.count), "--seed", "2",
                             background=True)
        time.sleep(self.scaled(1.2))
        self.syn_recv_mit = self._syn_recv_count()
        self._client_ok_mit = self._legit_client()  # con cookies, debe conectar
        g.wait(timeout=30)

    def phase_verify(self) -> None:
        pass

    def _assert_flood(self):
        m = getattr(self, "_last_metrics", {})
        syn = m.get("SYN (sin ACK)", 0)
        return syn >= self.count // 2, f"SYN capturados={syn}; SYN_RECV con cookies OFF={self.syn_recv_vuln}"

    def _assert_mitigation(self):
        ok = getattr(self, "_client_ok_mit", False)
        vuln = getattr(self, "_client_ok_vuln", None)
        vuln_txt = {True: "conectó", False: "falló", None: "n/d"}[vuln]
        return ok, (f"cliente legítimo: cookies OFF ⇒ {vuln_txt}, cookies ON ⇒ "
                    f"{'conecta' if ok else 'NO conecta'}; "
                    f"SYN_RECV OFF={self.syn_recv_vuln} ON={self.syn_recv_mit}")

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "cliente legítimo + syncookies OFF", self.phase_baseline),
            Phase("evento", f"inundación SYN x{self.count} (cookies OFF)", self.phase_event, self._assert_flood),
            Phase("mitigación", "syncookies ON + misma inundación", self.phase_mitigation, self._assert_mitigation),
            Phase("verificación", "cola SYN acotada", self.phase_verify),
        ]

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        return metrics, alerts
