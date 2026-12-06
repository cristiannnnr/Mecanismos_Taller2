"""Caso 9 — Priorización y correlación de alertas con SIEM/IA.

Lanza dos ataques contra el mismo activo (escaneo + inundación ICMP desde el
mismo origen), captura, corre los detectores LAB-08 y LAB-07 sobre la misma
captura y correlaciona sus alertas (más un evento de firewall) en un incidente
con el pipeline del informe. Reproduce el ejemplo INC-2026-0007 (score 76,
nivel Alto). Ningún bloqueo automático: cola de revisión humana.
"""
from __future__ import annotations

import time

from ..detect import detector_for
from ..detect.base import Finding
from ..siem import Signal, correlate, score_incident
from .base import Phase, Scenario


class Caso9Siem(Scenario):
    case = "caso9"
    title = "Correlación y priorización de alertas (SIEM)"

    def __init__(self, **kw):
        super().__init__(**kw)
        self._corr: dict = {}

    def total_capture_seconds(self) -> float:
        return min(120.0, 30.0 * self.time_scale)

    def setup(self) -> None:
        self.node_python("lab-web", "netlab.services.listeners",
                         "--ports", "21,22,80,443,3306,8080,8443", "--mode", "banner",
                         "--duration", "60", background=True, service=True)
        time.sleep(1.2)

    def phase_scan(self) -> None:
        self.node_python("lab-gen", "netlab.tools.synscan",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--max-port", "300", "--extra", "3306,8080,8443", "--rate", "800")

    def phase_icmp(self) -> None:
        self.node_python("lab-gen", "netlab.tools.icmp_gen",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--rate", "7.5", "--count", "20", "--size", "1472", "--mode", "flood")

    def build_phases(self) -> list[Phase]:
        return [
            Phase("reconocimiento", "escaneo de puertos (LAB-08)", self.phase_scan),
            Phase("inundación", "ICMP grande (LAB-07)", self.phase_icmp),
            Phase("correlación", "SIEM agrupa y prioriza", lambda: None, self._assert_corr),
        ]

    def _assert_corr(self):
        c = self._corr
        inc = c.get("incidentes", [])
        if not inc:
            return False, "no se formó ningún incidente"
        top = inc[0]
        ok = top["n_fuentes"] >= 2 and top["score"] >= 65
        return ok, (f"incidente sobre {top['activo']}: {top['n_fuentes']} fuentes, "
                    f"score {top['score']} ({top['nivel']})")

    def analyze(self):
        events = self._load_events()
        signals: list[Signal] = []
        for case in ("caso8", "caso7"):
            det = detector_for(case)
            if case == "caso7":
                self._icmp_payload_stats(det, events)
            for ev in events:
                from .base import _dict_to_event
                det.feed(_dict_to_event(ev))
            det.finalize()
            for a in det.alerts():
                signals.append(Signal(source="IDS", target="192.168.50.20", attacker="192.168.50.100",
                                      severity=a.severity, detail=f"{a.rule_id}: {a.summary[:70]}"))
        # Evento de firewall (segunda fuente de detección).
        signals.append(Signal(source="firewall", target="192.168.50.20", attacker="192.168.50.100",
                              severity="media", detail="conexiones nuevas fuera de la línea base"))
        self._corr = correlate(signals)

        example = score_incident(4, 4, 2)  # reproduce el ejemplo del informe
        top = self._corr["incidentes"][0] if self._corr["incidentes"] else {}
        metrics = {
            "Señales brutas": self._corr.get("eventos_brutos"),
            "Tras deduplicar": self._corr.get("tras_deduplicar"),
            "Incidentes": self._corr.get("n_incidentes"),
            "Incidente principal": f"{top.get('activo')} · {top.get('n_fuentes')} fuentes · "
                                   f"score {top.get('score')} ({top.get('nivel')})",
            "Factores del score": top.get("factores"),
            "Ejemplo informe (sev4,crit4,2 fuentes)": f"score {example['score']} ({example['nivel']})",
        }
        self._finding = Finding(
            identificador="CASO-09-VIVO",
            origen_destino="atacante 192.168.50.100 → activo 192.168.50.20 (varias fuentes)",
            observacion=f"{self._corr.get('eventos_brutos')} señales → {self._corr.get('n_incidentes')} incidente(s); "
                        f"principal score {top.get('score')} ({top.get('nivel')}).",
            hipotesis="Reconocimiento seguido de inundación desde un mismo host contra un activo crítico.",
            alternativas_benignas="Escáner autorizado no registrado, prueba de carga, reglas ruidosas.",
            validacion="Pipeline: normalizar→deduplicar→enriquecer→agrupar→score; factores guardados.",
            severidad="Alta en el activo crítico; revisión humana antes de contener.",
            accion="Escalar a revisión humana; identificar el host por MAC/puerto de switch; nunca bloqueo automático.",
        )
        self._last_metrics = metrics
        self._last_alerts = []
        return metrics, []

    def _icmp_payload_stats(self, det, events) -> None:
        from ..detect.base import shannon_entropy
        from ..net import PcapReader, decode
        from ..net.packet import ICMPSeg
        ents, pattern_ok = [], 0
        if self.session.pcap.exists():
            with PcapReader(self.session.pcap) as reader:
                for pkt in reader:
                    frame = decode(pkt.data)
                    l4 = frame.ip.l4 if frame.ip else None
                    if isinstance(l4, ICMPSeg) and l4.itype == 8 and len(l4.payload) >= 1000:
                        ents.append(shannon_entropy(l4.payload))
                        if l4.payload and set(l4.payload) == {l4.icmpseq % 256}:
                            pattern_ok += 1
        if hasattr(det, "set_payload_stats"):
            det.set_payload_stats(ents, pattern_ok)
