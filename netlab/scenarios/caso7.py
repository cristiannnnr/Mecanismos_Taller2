"""Caso 7 — ICMP atípico (inundación vs. túnel) con mitigación por límite de tasa.

Fases:
1. Línea base: ``ping -c4`` de diagnóstico (gen → web).
2. Evento: ráfaga de Echo Request de 1 472 B a ~7,5/s (≈450/min, la tasa del
   informe) con payload de un byte repetido (entropía 0). El servidor responde.
3. Mitigación: ``nft`` deja pasar como máximo 3 Echo Request/s en el servidor y
   descarta el resto; se repite una ráfaga (más rápida) con su propio ``icmp.ident``
   para que en Wireshark se vea cuántas solicitudes quedaron sin respuesta.
4. Verificación: el ping de diagnóstico (2,5/s) sigue funcionando tras la mitigación.

La variante ``--variant tunnel`` usa payload de alta entropía para contrastar la
firma de un verdadero túnel.
"""
from __future__ import annotations

import time

from ..detect.base import shannon_entropy
from ..net import PcapReader, decode
from ..net.packet import ICMPSeg
from .base import Phase, Scenario

# Marcadores para aislar cada ráfaga en Wireshark con ``icmp.ident == 0x....``.
EVENT_ID = 0x1337         # ráfaga del evento (la que usa icmp_gen por defecto)
MITIGATION_ID = 0x1338    # ráfaga repetida bajo la mitigación
MITIGATION_RATE = 20.0    # Echo Request por segundo
MITIGATION_COUNT = 30     # solicitudes de la ráfaga bajo mitigación


class Caso7Icmp(Scenario):
    case = "caso7"
    title = "ICMP atípico: inundación/túnel y mitigación"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.flood_count = 12 if self.quick else 45
        self.rate = 7.5
        self.size = 1472
        self.mode = "tunnel" if self.variant == "tunnel" else "flood"
        self._ping_after_ok = False
        self._mit_req = 0
        self._mit_rep = 0

    def total_capture_seconds(self) -> float:
        # Cubre las 4 fases con margen. No se recorta en quick; el agente se
        # detiene por SIGTERM al terminar las fases.
        return min(120.0, (self.flood_count / self.rate + 25.0) * self.time_scale)

    # ── Fases ──────────────────────────────────────────────────────────────────
    def phase_baseline(self) -> None:
        self.node_exec("lab-gen", ["ping", "-c", "4", "-i", "0.3", "-W", "1", "192.168.50.20"])

    def phase_event(self) -> None:
        self.node_python("lab-gen", "netlab.tools.icmp_gen",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--rate", str(self.rate), "--count", str(self.flood_count),
                         "--size", str(self.size), "--mode", self.mode)

    def phase_mitigation(self) -> None:
        # Límite de tasa en el servidor: deja pasar hasta 3 Echo Request/s (ráfaga 3) y
        # descarta el resto. No toca los demás tipos ICMP (3, 11...) ni el ping lento.
        web = "lab-web"
        self.node_exec(web, ["nft", "add", "table", "inet", "lab"])
        self.node_exec(web, ["nft", "add", "chain", "inet", "lab", "input",
                             "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"])
        self.node_exec(web, ["nft", "add", "rule", "inet", "lab", "input",
                             "icmp", "type", "echo-request",
                             "limit", "rate", "3/second", "burst", "3", "packets", "accept"])
        self.node_exec(web, ["nft", "add", "rule", "inet", "lab", "input",
                             "icmp", "type", "echo-request", "drop"])
        # Misma ráfaga, ahora más rápida (20/s) y con su propio icmp.ident para poder aislarla
        # en Wireshark: con el límite, las respuestas deben ser muchas menos que las solicitudes.
        self.node_python("lab-gen", "netlab.tools.icmp_gen",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--rate", str(MITIGATION_RATE), "--count", str(MITIGATION_COUNT),
                         "--size", str(self.size), "--mode", self.mode,
                         "--id", hex(MITIGATION_ID))

    def phase_verify(self) -> None:
        time.sleep(1.2)  # el cubo de fichas del límite se rellena; el ping lento (2,5/s) debe pasar
        r = self.node_exec("lab-gen", ["ping", "-c", "3", "-i", "0.4", "-W", "2", "192.168.50.20"])
        self._ping_after_ok = (getattr(r, "returncode", 1) == 0)

    # ── Aserciones ──────────────────────────────────────────────────────────────
    def _assert_event(self):
        m = getattr(self, "_last_metrics", {})
        req = m.get("Echo Request (tipo 8)", 0)
        ent = getattr(self, "_ent_mean", 0.0)
        count_ok = req >= self.flood_count
        if self.mode == "tunnel":
            ent_ok = ent > 3.0
            ent_msg = f"entropía media={ent:.2f} (túnel ⇒ alta)"
        else:
            ent_ok = ent < 1.0
            ent_msg = f"entropía media={ent:.2f} (inundación ⇒ ~0)"
        return count_ok and ent_ok, f"Echo Request={req} (≥{self.flood_count}); {ent_msg}"

    def _assert_mitigation(self):
        req, rep = self._mit_req, self._mit_rep
        limited = req >= MITIGATION_COUNT // 2 and rep < req * 0.6
        ok = self._ping_after_ok and limited
        return ok, (f"ráfaga bajo mitigación (icmp.ident {hex(MITIGATION_ID)}): {req} solicitudes, "
                    f"{rep} respuestas ({'limitada' if limited else 'NO limitada'}); "
                    f"ping de diagnóstico: {'responde' if self._ping_after_ok else 'NO responde'}")

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "ping -c4 de diagnóstico", self.phase_baseline),
            Phase("evento", f"ráfaga ICMP {self.mode} {self.rate}/s x{self.flood_count}",
                  self.phase_event, self._assert_event),
            Phase("mitigación", f"nft: máx. 3 Echo Request/s; ráfaga x{MITIGATION_COUNT} a {MITIGATION_RATE:g}/s",
                  self.phase_mitigation),
            Phase("verificación", "el ping de diagnóstico sigue vivo", self.phase_verify,
                  self._assert_mitigation),
        ]

    # ── Estadísticas de payload para el detector ────────────────────────────────
    def _apply_payload_stats(self, det, events) -> None:
        # Entropía y patrón se miden sobre la carga grande de la ráfaga
        # (>=1000 B): el ping de diagnóstico de 56 B es tráfico normal de
        # contexto y no forma parte de la firma del evento.
        entropies: list[float] = []
        pattern_ok = 0
        if self.session.pcap.exists():
            with PcapReader(self.session.pcap) as reader:
                for pkt in reader:
                    frame = decode(pkt.data)
                    l4 = frame.ip.l4 if frame.ip else None
                    if isinstance(l4, ICMPSeg) and l4.itype == 8 and len(l4.payload) >= 1000:
                        entropies.append(shannon_entropy(l4.payload))
                        if l4.payload and set(l4.payload) == {l4.icmpseq % 256}:
                            pattern_ok += 1
        if hasattr(det, "set_payload_stats"):
            det.set_payload_stats(entropies, pattern_ok)
        self._ent_mean = (sum(entropies) / len(entropies)) if entropies else 0.0

    def _count_mitigation_burst(self) -> None:
        """Cuenta, en la captura, solicitudes y respuestas de la ráfaga bajo mitigación."""
        self._mit_req = self._mit_rep = 0
        if not self.session.pcap.exists():
            return
        with PcapReader(self.session.pcap) as reader:
            for pkt in reader:
                frame = decode(pkt.data)
                l4 = frame.ip.l4 if frame.ip else None
                if isinstance(l4, ICMPSeg) and l4.icmpid == MITIGATION_ID:
                    if l4.itype == 8:
                        self._mit_req += 1
                    elif l4.itype == 0:
                        self._mit_rep += 1

    def analyze(self):
        metrics, alerts = super().analyze()
        self._last_metrics = metrics
        self._count_mitigation_burst()
        return metrics, alerts
