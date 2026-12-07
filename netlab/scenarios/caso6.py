"""Caso 6 — Reflexión/amplificación UDP a escala de laboratorio.

Fases:
1. Línea base: resolver que amplifica; consultas legítimas pequeñas.
2. Evento: generador con origen falsificado = la víctima (lab-analyst); el
   resolver responde amplificado a la víctima, que recibe lo que no pidió.
3. Mitigación: límite de tasa (RRL) en el resolver; se repite la reflexión, marcada
   con ``dns.id >= 0xf000``, y en Wireshark se ve cuántas respuestas llegan ya a la víctima.
4. Verificación: el detector mide el factor de amplificación y la víctima.

No se apunta a ningún tercero: víctima y resolver están dentro del lab y el
``guard`` lo exige. ``caso6_mitigacion/monitor_local.py`` queda como referencia
del patrón "sin amplificación".

El filtrado anti-spoofing (BCP 38 / uRPF) es un control del proveedor de red y NO se
simula aquí: dentro de una misma LAN conmutada ningún filtro L3 del servidor puede
saber que el origen de una consulta es falso.
"""
from __future__ import annotations

import struct
import time

from ..net import PcapReader, decode
from ..net.packet import UDPSeg
from .base import Phase, Scenario

MIT_TXID = 0xF000   # dns.id >= MIT_TXID marca la reflexión posterior a la mitigación
MIT_RATE = 40.0
MIT_COUNT = 60


class Caso6UdpReflex(Scenario):
    case = "caso6"
    title = "Reflexión/amplificación UDP (víctima simulada en el lab)"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.count = 40 if self.quick else 80
        self.rate = 20.0
        self.amplify = 6
        self._mit_requests = 0
        self._mit_to_victim = 0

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
        # RRL: el resolver responde como mucho 5 consultas/s (ráfaga 5); el resto se descarta
        # antes de llegar al servidor DNS, así que ya no se genera respuesta hacia la víctima.
        dns = "lab-dns"
        self.node_exec(dns, ["nft", "add", "table", "inet", "lab"])
        self.node_exec(dns, ["nft", "add", "chain", "inet", "lab", "input",
                             "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"])
        self.node_exec(dns, ["nft", "add", "rule", "inet", "lab", "input",
                             "udp", "dport", "53", "limit", "rate", "5/second", "burst", "5", "packets", "accept"])
        self.node_exec(dns, ["nft", "add", "rule", "inet", "lab", "input", "udp", "dport", "53", "drop"])
        r = self.node_exec(dns, ["nft", "list", "ruleset"])
        self._rrl = "dport 53" in getattr(r, "stdout", "") and "drop" in getattr(r, "stdout", "")
        # La misma reflexión, más rápida y marcada con dns.id >= 0xf000.
        self.node_python("lab-gen", "netlab.tools.udp_reflect",
                         "--victim", "192.168.50.10", "--resolver", "192.168.50.53",
                         "--rate", str(MIT_RATE), "--count", str(MIT_COUNT),
                         "--txid-base", hex(MIT_TXID))

    def _assert_event(self):
        alerts = getattr(self, "_last_alerts", [])
        m = getattr(self, "_last_metrics", {})
        has = any(a.get("rule_id") == "LAB-06" for a in alerts)
        return has, (f"alerta LAB-06 {'presente' if has else 'ausente'}; "
                     f"factor={m.get('Factor de amplificación')}, víctima={m.get('Víctima (más respuestas)')}")

    def _assert_mitigation(self):
        req, rsp = self._mit_requests, self._mit_to_victim
        limited = req >= MIT_COUNT // 2 and rsp < req * 0.6
        ok = getattr(self, "_rrl", False) and limited
        return ok, (f"reflexión bajo RRL (dns.id ≥ {hex(MIT_TXID)}): {req} solicitudes falsificadas, "
                    f"{rsp} respuestas llegan a la víctima ({'limitada' if limited else 'NO limitada'}); "
                    f"regla nft: {'aplicada' if getattr(self, '_rrl', False) else 'ausente'}")

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "resolver amplificador + consultas benignas", self.phase_baseline),
            Phase("evento", f"reflexión x{self.count} (víctima=.10)", self.phase_event, self._assert_event),
            Phase("mitigación", f"RRL nft: máx. 5 consultas/s; reflexión x{MIT_COUNT} a {MIT_RATE:g}/s",
                  self.phase_mitigation, self._assert_mitigation),
            Phase("verificación", "factor y víctima", lambda: None),
        ]

    def _count_mitigation_burst(self) -> None:
        """Solicitudes falsificadas y respuestas hacia la víctima con dns.id >= MIT_TXID."""
        self._mit_requests = self._mit_to_victim = 0
        if not self.session.pcap.exists():
            return
        with PcapReader(self.session.pcap) as reader:
            for pkt in reader:
                frame = decode(pkt.data)
                l4 = frame.ip.l4 if frame.ip else None
                if not isinstance(l4, UDPSeg) or len(l4.payload) < 12:
                    continue
                if struct.unpack("!H", l4.payload[:2])[0] < MIT_TXID:
                    continue
                if l4.dport == 53:
                    self._mit_requests += 1
                elif l4.sport == 53 and frame.ip.dst == "192.168.50.10":
                    self._mit_to_victim += 1

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        self._last_alerts = alerts
        self._count_mitigation_burst()
        return metrics, alerts
