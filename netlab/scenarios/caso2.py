"""Caso 2 — DNS tunneling contra un resolver real de laboratorio.

Fases:
1. Línea base: resolver DNS activo; consultas benignas (nombres cortos tipo A).
2. Evento: consultas TXT con etiquetas Base64 largas y de alta entropía bajo un
   único dominio base (patrón de exfiltración del informe).
3. Mitigación: ``nft`` deja pasar como máximo 3 consultas/s a UDP/53 y descarta el
   resto; se repite una ráfaga del túnel, marcada con ``dns.id >= 0xf000`` para
   aislarla en Wireshark (ahí se ve que muchas consultas quedan sin respuesta).
4. Verificación: el detector mide longitud, entropía, tasa y proporción TXT.
"""
from __future__ import annotations

import struct
import time

from ..net import PcapReader, decode
from ..net.packet import UDPSeg
from .base import Phase, Scenario

# Ráfaga posterior a la mitigación: sus consultas llevan dns.id >= MIT_TXID.
MIT_TXID = 0xF000
MIT_RATE = 15.0   # consultas por segundo
MIT_COUNT = 30    # consultas de la ráfaga


class Caso2DnsTunnel(Scenario):
    case = "caso2"
    title = "DNS tunneling: etiquetas Base64 de alta entropía"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.tunnel_count = 30 if self.quick else 60
        self.benign_count = 6 if self.quick else 15
        self.rate = 7.0
        self._mit_queries = 0
        self._mit_responses = 0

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
        # Límite de respuestas: el resolver atiende hasta 3 consultas/s (ráfaga 3) y el
        # resto se descarta ANTES de llegar al servidor DNS (sin esta segunda regla, 'accept'
        # con política por defecto 'accept' no limitaría nada).
        dns = "lab-dns"
        self.node_exec(dns, ["nft", "add", "table", "inet", "lab"])
        self.node_exec(dns, ["nft", "add", "chain", "inet", "lab", "input",
                             "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"])
        self.node_exec(dns, ["nft", "add", "rule", "inet", "lab", "input",
                             "udp", "dport", "53", "limit", "rate", "3/second", "burst", "3", "packets", "accept"])
        self.node_exec(dns, ["nft", "add", "rule", "inet", "lab", "input", "udp", "dport", "53", "drop"])
        r = self.node_exec(dns, ["nft", "list", "ruleset"])
        self._rrl = "dport 53" in getattr(r, "stdout", "") and "drop" in getattr(r, "stdout", "")
        # Misma técnica de túnel, ahora bajo el límite. dns.id >= 0xf000 marca esta ráfaga.
        self.node_python("lab-analyst", "netlab.tools.dns_gen",
                         "--dst", "192.168.50.53", "--mode", "tunnel",
                         "--rate", str(MIT_RATE), "--count", str(MIT_COUNT),
                         "--txid-base", hex(MIT_TXID))

    def _assert_event(self):
        alerts = getattr(self, "_last_alerts", [])
        m = getattr(self, "_last_metrics", {})
        has = any(a.get("rule_id") == "LAB-02" for a in alerts)
        return has, (f"alerta LAB-02 {'presente' if has else 'ausente'}; "
                     f"consultas={m.get('Consultas DNS')}, TXT={m.get('Proporción TXT')}, "
                     f"{m.get('Entropía etiqueta','')}")

    def _assert_mitigation(self):
        q, r = self._mit_queries, self._mit_responses
        limited = q >= MIT_COUNT // 2 and r < q * 0.6
        ok = getattr(self, "_rrl", False) and limited
        return ok, (f"ráfaga bajo el límite (dns.id ≥ {hex(MIT_TXID)}): {q} consultas, {r} respuestas "
                    f"({'limitada' if limited else 'NO limitada'}); regla nft: "
                    f"{'aplicada' if getattr(self, '_rrl', False) else 'ausente'}")

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "resolver + consultas benignas", self.phase_baseline),
            Phase("evento", f"túnel DNS: {self.tunnel_count} TXT Base64", self.phase_event, self._assert_event),
            Phase("mitigación", f"nft: máx. 3 consultas/s; ráfaga x{MIT_COUNT} a {MIT_RATE:g}/s",
                  self.phase_mitigation, self._assert_mitigation),
            Phase("verificación", "firma: longitud, entropía, TXT", lambda: None),
        ]

    def _count_mitigation_burst(self) -> None:
        """Cuenta consultas y respuestas de la ráfaga bajo el límite (dns.id >= MIT_TXID)."""
        self._mit_queries = self._mit_responses = 0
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
                    self._mit_queries += 1
                elif l4.sport == 53:
                    self._mit_responses += 1

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        self._last_alerts = alerts
        self._count_mitigation_burst()
        return metrics, alerts
