"""Caso 8 — Escaneo de puertos y fingerprinting, con bloqueo temporal.

Fases:
1. Línea base: el servidor expone sus servicios (listeners con banner).
2. Evento: ``synscan`` barre los puertos de ``lab-web`` desde ``lab-gen``.
3. Mitigación: se aplica una regla ``nft`` que bloquea temporalmente al origen.
4. Verificación: un re-escaneo (ventana TCP 2048, para aislarlo en Wireshark) ya no
   recibe ninguna respuesta.
"""
from __future__ import annotations

from ..net import PcapReader, decode
from ..net.packet import TCPSeg
from .base import Phase, Scenario

OPEN_PORTS = [21, 22, 80, 443, 3306, 8080, 8443]
VERIFY_PORTS = 50   # el re-escaneo cubre los puertos 1..50
VERIFY_WIN = 2048   # marcador de fase: tcp.window_size_value == 2048


class Caso8PortScan(Scenario):
    case = "caso8"
    title = "Escaneo de puertos y fingerprinting"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.max_port = 300 if self.quick else 1024
        self.rate = 800.0
        self._verify_syns = 0
        self._verify_answered = 0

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
        # Reintento de barrido corto bajo el bloqueo: los SYN llevan ventana 2048 (marcador de
        # fase) y semilla propia; el servidor descarta antes de responder, así que NO debe
        # volver ni un SYN/ACK ni un RST para ellos.
        self.node_python("lab-gen", "netlab.tools.synscan",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--max-port", str(VERIFY_PORTS), "--extra", "", "--rate", "500",
                         "--win", str(VERIFY_WIN), "--seed", "9")

    def _assert_scan(self):
        m = getattr(self, "_last_metrics", {})
        open_detected = set(m.get("Puertos abiertos", []))
        expected = set(OPEN_PORTS)
        ok = expected.issubset(open_detected)
        return ok, f"puertos abiertos detectados={sorted(open_detected)} (esperados {OPEN_PORTS})"

    def _assert_block(self):
        return getattr(self, "_rule_present", False), (
            "regla nft de bloqueo del origen: " + ("presente" if getattr(self, "_rule_present", False) else "ausente"))

    def _assert_verify(self):
        sent, answered = self._verify_syns, self._verify_answered
        ok = sent >= VERIFY_PORTS - 5 and answered == 0
        return ok, (f"re-escaneo bajo bloqueo (tcp.window_size_value=={VERIFY_WIN}): {sent} SYN, "
                    f"{answered} con respuesta (SYN/ACK o RST); esperado 0")

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "servidor expone servicios", lambda: None),
            Phase("evento", f"barrido SYN 1..{self.max_port}+altos", self.phase_scan, self._assert_scan),
            Phase("mitigación", "nft bloquea el origen (timeout/revisión)", self.phase_mitigation, self._assert_block),
            Phase("verificación", f"re-escaneo de {VERIFY_PORTS} puertos bajo bloqueo", self.phase_verify,
                  self._assert_verify),
        ]

    def _count_verification(self) -> None:
        """Cuenta los SYN del re-escaneo (ventana 2048) y cuántos obtuvieron respuesta."""
        self._verify_syns = self._verify_answered = 0
        if not self.session.pcap.exists():
            return
        sent: set[tuple[int, int]] = set()
        replies: set[tuple[int, int]] = set()
        with PcapReader(self.session.pcap) as reader:
            for pkt in reader:
                frame = decode(pkt.data)
                l4 = frame.ip.l4 if frame.ip else None
                if not isinstance(l4, TCPSeg):
                    continue
                if l4.flags == 0x02 and l4.win == VERIFY_WIN:
                    sent.add((l4.sport, l4.dport))
                elif l4.flags & 0x04 or l4.flags == 0x12:           # RST o SYN/ACK del servidor
                    replies.add((l4.dport, l4.sport))               # (puerto del escáner, puerto del servidor)
        self._verify_syns = len(sent)
        self._verify_answered = len(sent & replies)

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        self._count_verification()
        return metrics, alerts
