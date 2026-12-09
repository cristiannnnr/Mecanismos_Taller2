"""Detectores de los casos 1, 2, 5, 7 y 8 (reglas LAB-01, LAB-02, LAB-05,
LAB-07, LAB-08). Reproducen las cifras verificadas del informe v2.
"""
from __future__ import annotations

import collections
import statistics as st
from typing import Any

from ..core.events import Event
from .base import Alert, Detector, Finding, shannon_entropy

SYN, RST, FIN, ACK = 0x02, 0x04, 0x01, 0x10
SYN_ONLY = 0x02
SYN_ACK = 0x12
ACK_ONLY = 0x10


# ══════════════════════════════════════════════════════════════════════════════
class Caso1SynFlood(Detector):
    rule_id, name, case, severity = "LAB-01", "TCP SYN Flood", "caso1", "alta"

    def __init__(self) -> None:
        super().__init__()
        self.syn = self.synack = self.ack = 0
        self.src_counter: collections.Counter = collections.Counter()
        self.per_sec: dict[int, int] = collections.defaultdict(int)
        self.wins: set[int] = set()
        self.optlen_total = 0

    def _observe(self, ev: Event) -> None:
        if ev.proto != "TCP" or ev.flags is None:
            return
        if ev.flags == SYN_ONLY:
            self.syn += 1
            self.src_counter[ev.ip_src] += 1
            self.per_sec[int(ev.ts)] += 1
            if ev.win is not None:
                self.wins.add(ev.win)
            self.optlen_total += ev.optlen or 0
        elif ev.flags == SYN_ACK:
            self.synack += 1
        elif ev.flags == ACK_ONLY:
            self.ack += 1

    def _finalize(self) -> None:
        dur = self.duration or 1e-9
        ratio = self.syn / self.synack if self.synack else float("inf")
        single = sum(1 for v in self.src_counter.values() if v == 1)
        self._metrics = {
            "SYN (sin ACK)": self.syn,
            "SYN/ACK": self.synack,
            "ACK final": self.ack,
            "IP origen distintas": len(self.src_counter),
            "IP con un solo SYN": f"{single} ({single / max(len(self.src_counter),1) * 100:.1f} %)",
            "Relación SYN:SYN/ACK": f"{ratio:.1f} : 1" if self.synack else "sin SYN/ACK",
            "Tasa media": f"{self.syn / dur:.0f} SYN/s",
            "Ventana TCP": sorted(self.wins),
            "Opciones TCP en SYN": f"{self.optlen_total} bytes",
        }

    def _build(self) -> None:
        many_sources = len(self.src_counter) > 100
        # Proporción de handshakes completados respecto a los SYN/ACK emitidos.
        # En una inundación con orígenes falsificados casi ningún SYN/ACK recibe
        # el ACK final (sea porque el servidor apenas responde, como en el PCAP,
        # o porque responde pero el origen falso no contesta, como en vivo).
        completion = self.ack / self.synack if self.synack else 0.0
        incomplete = completion < 0.2
        if many_sources and incomplete and self.syn >= 200:
            self._alerts.append(Alert(
                self.rule_id, self.case, self.severity,
                f"Inundación SYN: {self.syn} SYN desde {len(self.src_counter)} orígenes; "
                f"{self.synack} SYN/ACK pero solo {self.ack} ACK finales "
                f"({completion*100:.1f}% de handshakes completos).",
                evidence={"syn": self.syn, "synack": self.synack, "ack": self.ack,
                          "unique_src": len(self.src_counter), "completion": round(completion, 3)},
            ))
        self._finding = Finding(
            identificador="CASO-01-VIVO",
            origen_destino=f"{len(self.src_counter)} IP 10.0.0.0/16 → 192.168.50.20:80/TCP",
            observacion=f"{self.syn} SYN sin ACK en {self.duration:.2f} s; "
                        f"{self.synack} SYN/ACK; {self.ack} ACK finales.",
            hipotesis="Inundación SYN con direcciones de origen falsificadas.",
            alternativas_benignas="Pico legítimo de clientes, prueba de carga, reintentos tras un balanceador.",
            validacion="tcp.flags.syn==1 && tcp.flags.ack==0; conteo de orígenes únicos y ventana TCP fija.",
            severidad="Alta: impacto directo en disponibilidad.",
            accion="SYN cookies en el servidor y límite de tasa en el gateway; verificar clientes legítimos.",
        )


# ══════════════════════════════════════════════════════════════════════════════
class Caso2DnsTunnel(Detector):
    rule_id, name, case, severity = "LAB-02", "DNS tunneling", "caso2", "alta"

    def __init__(self) -> None:
        super().__init__()
        self.queries = 0
        self.qtypes: collections.Counter = collections.Counter()
        self.base_domains: collections.Counter = collections.Counter()
        self.first_labels: list[str] = []

    def _observe(self, ev: Event) -> None:
        if not ev.is_dns or not ev.dns_qname:
            return
        self.queries += 1
        self.qtypes[ev.dns_qtype] += 1
        labels = ev.dns_qname.split(".")
        if labels:
            self.first_labels.append(labels[0])
            self.base_domains[".".join(labels[1:])] += 1

    def _finalize(self) -> None:
        dur = self.duration or 1e-9
        lens = [len(x) for x in self.first_labels] or [0]
        ents = [shannon_entropy(x) for x in self.first_labels] or [0.0]
        txt = self.qtypes.get(16, 0)
        self._metrics = {
            "Consultas DNS": self.queries,
            "Tasa": f"{self.queries / dur:.2f} q/s = {self.queries / dur * 60:.0f} q/min",
            "Tipos de registro": {("TXT" if k == 16 else k): v for k, v in self.qtypes.items()},
            "Proporción TXT": f"{txt / max(self.queries,1) * 100:.0f} %",
            "Dominio base": dict(self.base_domains),
            "Longitud etiqueta": f"min={min(lens)} media={st.mean(lens):.1f} max={max(lens)}",
            "Entropía etiqueta": f"min={min(ents):.2f} media={st.mean(ents):.2f} max={max(ents):.2f} bits/car",
            "Etiquetas distintas": f"{len(set(self.first_labels))} de {len(self.first_labels)}",
        }
        self._len_mean = st.mean(lens)
        self._ent_mean = st.mean(ents)
        self._txt_ratio = txt / max(self.queries, 1)

    def _build(self) -> None:
        suspicious = self._len_mean > 25 and self._ent_mean > 3.5 and self._txt_ratio > 0.8
        if suspicious and self.queries > 50:
            self._alerts.append(Alert(
                self.rule_id, self.case, self.severity,
                f"Posible túnel DNS: etiqueta media {self._len_mean:.0f} car, "
                f"entropía {self._ent_mean:.2f} bits/car, {self._txt_ratio*100:.0f} % TXT.",
                evidence={"queries": self.queries, "label_len_mean": round(self._len_mean, 1),
                          "entropy_mean": round(self._ent_mean, 2)},
            ))
        self._finding = Finding(
            identificador="CASO-02-VIVO",
            origen_destino="192.168.50.10 → 192.168.50.53 (UDP/53)",
            observacion=f"{self.queries} consultas, {self._metrics['Proporción TXT']} TXT, "
                        f"etiqueta media {self._len_mean:.0f} car, entropía {self._ent_mean:.2f} bits/car.",
            hipotesis="Exfiltración por túnel DNS en etiquetas Base64.",
            alternativas_benignas="Telemetría, antivirus o CDN que usan subdominios dinámicos.",
            validacion="udp.port==53 && dns; longitud y entropía de la primera etiqueta; tasa por cliente.",
            severidad="Alta: posible salida encubierta de datos.",
            accion="Forzar el resolver autorizado, registrar consultas y aplicar filtrado DNS; investigar el host.",
        )


# ══════════════════════════════════════════════════════════════════════════════
class Caso5TcpReset(Detector):
    rule_id, name, case, severity = "LAB-05", "TCP RST inesperados", "caso5", "media"

    def __init__(self) -> None:
        super().__init__()
        self.flag_counts: collections.Counter = collections.Counter()
        self.fin = 0
        self._pending: dict[int, dict] = {}
        self.delays: list[float] = []
        self.seq_ok = 0
        self.rst_sources: collections.Counter = collections.Counter()
        self.app_bytes = 0

    def _observe(self, ev: Event) -> None:
        if ev.proto != "TCP" or ev.flags is None:
            return
        self.flag_counts[ev.flag_names or "(none)"] += 1
        self.app_bytes += ev.payload_len
        if ev.flags & FIN:
            self.fin += 1
        if ev.flags == SYN_ACK:
            self._pending[ev.dport] = {"isn_srv": ev.seq}
        elif ev.flags == ACK_ONLY and ev.sport in self._pending:
            self._pending[ev.sport]["t_ack"] = ev.ts
        elif (ev.flags & RST) and ev.dport in self._pending and "t_ack" in self._pending[ev.dport]:
            s = self._pending.pop(ev.dport)
            self.delays.append(ev.ts - s["t_ack"])
            if ev.seq == (s["isn_srv"] + 1) & 0xFFFFFFFF:
                self.seq_ok += 1
            self.rst_sources[(ev.ip_src, ev.eth_src)] += 1

    def _finalize(self) -> None:
        n = len(self.delays)
        self._metrics = {
            "Conteo por flags": dict(self.flag_counts),
            "Sesiones handshake+RST": n,
            "Bytes de aplicación": self.app_bytes,
            "Handshake→RST": (f"min={min(self.delays):.2f}s media={st.mean(self.delays):.2f}s "
                              f"max={max(self.delays):.2f}s") if n else "sin datos",
            "RST con seq válido": f"{self.seq_ok} de {n}",
            "Cierres con FIN": self.fin,
            "Origen de los RST": {f"{ip} ({mac})": c for (ip, mac), c in self.rst_sources.items()},
        }
        self._all_seq_ok = (n > 0 and self.seq_ok == n)
        self._single_source = len(self.rst_sources) == 1
        self._idle = self.app_bytes == 0

    def _build(self) -> None:
        if self.delays and self._all_seq_ok and self._single_source and self._idle:
            hyp = ("Patrón consistente con timeout de la tabla de estados del gateway "
                   "(RST tras inactividad, seq válido, un solo emisor, cero datos).")
            alt = "Confirmar con el log del gateway; no se infiere manipulación."
            sev = "Media: no hay evidencia de inyección."
        else:
            hyp = "RST heterogéneos: revisar posible inyección o desincronización."
            alt = "Reinicio de servicio, firewall o pérdida de conectividad."
            sev = "Media-alta: requiere correlación adicional."
            if self.delays:
                self._alerts.append(Alert(
                    self.rule_id, self.case, "media",
                    "RST fuera de patrón de timeout; correlacionar con logs antes de concluir MITM.",
                    evidence={"sessions": len(self.delays), "seq_ok": self.seq_ok},
                ))
        self._finding = Finding(
            identificador="CASO-05-VIVO",
            origen_destino=", ".join(self._metrics["Origen de los RST"].keys()) or "sin RST",
            observacion=f"{len(self.delays)} sesiones con handshake y RST; {self.app_bytes} bytes de datos; "
                        f"{self.fin} cierres FIN.",
            hipotesis=hyp,
            alternativas_benignas=alt,
            validacion="tcp.flags.reset==1; tiempo handshake→RST, validez de seq y MAC emisora.",
            severidad=sev,
            accion="Validar contra el log del gateway; TLS correcto, segmentación y detección IDS.",
        )


# ══════════════════════════════════════════════════════════════════════════════
class Caso7Icmp(Detector):
    rule_id, name, case, severity = "LAB-07", "ICMP atípico", "caso7", "media"

    def __init__(self) -> None:
        super().__init__()
        self.echo_req = 0
        self.echo_rep = 0
        self.sizes: collections.Counter = collections.Counter()
        self.ent_per_pkt: list[float] = []
        self.pattern_ok = 0
        self.per_min: dict[int, int] = collections.defaultdict(int)
        self._times: list[float] = []
        self.srcs: set[str] = set()
        self.dsts: set[str] = set()
        self._per_sec: collections.Counter = collections.Counter()
        self.n_measured = 0

    def _observe(self, ev: Event) -> None:
        if ev.proto != "ICMP" or ev.icmp_type is None:
            return
        if ev.icmp_type == 0:
            self.echo_rep += 1
            return
        if ev.icmp_type != 8:
            return
        self.echo_req += 1
        self.sizes[ev.payload_len] += 1
        self.per_min[int(ev.ts // 60)] += 1
        self._per_sec[int(ev.ts)] += 1
        self._times.append(ev.ts)
        if ev.ip_src:
            self.srcs.add(ev.ip_src)
        if ev.ip_dst:
            self.dsts.add(ev.ip_dst)
        # Reconstruir patrón del payload desde el evento no es posible (no lo
        # guardamos entero); el detector en vivo usa el flujo crudo. Para replay
        # aproximamos con los metadatos disponibles: tamaño fijo repetido.

    def set_payload_stats(self, entropies: list[float], pattern_ok: int) -> None:
        """Permite a la fuente cruda inyectar estadísticas de payload reales
        (medidas sobre los paquetes grandes de la ráfaga)."""
        self.ent_per_pkt = entropies
        self.pattern_ok = pattern_ok
        self.n_measured = len(entropies)

    def _finalize(self) -> None:
        dur = self.duration or 1e-9
        ia = [b - a for a, b in zip(self._times, self._times[1:])]
        ent_mean = st.mean(self.ent_per_pkt) if self.ent_per_pkt else 0.0
        peak_per_sec = max(self._per_sec.values()) if self._per_sec else 0
        measured = self.n_measured or self.echo_req
        self._metrics = {
            "Echo Request (tipo 8)": self.echo_req,
            "Echo Reply (tipo 0)": self.echo_rep,
            "Tasa media": f"{self.echo_req / dur * 60:.0f} Echo Request/min ({dur:.1f} s de captura)",
            "Tasa pico": f"{peak_per_sec * 60} Echo Request/min ({peak_per_sec}/s)",
            "Tamaño de payload": dict(self.sizes),
            "Entropía (carga grande)": f"media={ent_mean:.2f} bits/byte sobre {measured} paquetes",
            "Patrón byte=seq%256": f"{self.pattern_ok} de {measured}" if self.ent_per_pkt else "no medido en replay",
            "Intervalo entre paquetes": (f"media={st.mean(ia)*1000:.0f} ms desv={st.pstdev(ia)*1000:.0f} ms"
                                         if ia else "sin datos"),
            "Origen → destino": f"{sorted(self.srcs)} → {sorted(self.dsts)}",
        }
        self._rate_min = max(peak_per_sec * 60, self.echo_req / dur * 60)
        self._big = any(s >= 1000 for s in self.sizes)
        self._ent_mean = ent_mean

    def _build(self) -> None:
        if self._big and (self._rate_min > 300 or self.echo_req > 100):
            tunnel = self._ent_mean > 4.0
            summary = (f"Volumen ICMP anómalo: {self.echo_req} Echo Request, "
                       f"pico {self._rate_min:.0f}/min, payload {list(self.sizes)} B. ")
            summary += ("Entropía alta: compatible con túnel." if tunnel
                        else "Entropía ~0: inundación/prueba unidireccional, no túnel.")
            self._alerts.append(Alert(
                self.rule_id, self.case, self.severity, summary,
                evidence={"echo_req": self.echo_req, "rate_min": round(self._rate_min),
                          "entropy_mean": round(self._ent_mean, 2)},
            ))
        self._finding = Finding(
            identificador="CASO-07-VIVO",
            origen_destino=f"{sorted(self.srcs)} → {sorted(self.dsts)} (ICMP)",
            observacion=f"{self.echo_req} Echo Request, {self._rate_min:.0f}/min, "
                        f"payload {list(self.sizes)} B, {self.echo_rep} Echo Reply.",
            hipotesis=("Inundación/prueba de carga unidireccional (entropía baja)."
                       if self._ent_mean <= 4.0 else "Posible túnel ICMP (entropía alta)."),
            alternativas_benignas="Diagnóstico intensivo, monitorización o MTU discovery.",
            validacion="icmp.type==8 && data.len>100; tasa, tamaño, entropía y periodicidad.",
            severidad="Media: anomalía de volumen, no necesariamente ataque.",
            accion="Permitir solo ICMP necesario, límites de tasa proporcionados, monitorizar sin bloquear diagnóstico.",
        )


# ══════════════════════════════════════════════════════════════════════════════
class Caso6UdpReflex(Detector):
    rule_id, name, case, severity = "LAB-06", "Reflexión/amplificación UDP", "caso6", "alta"

    def __init__(self) -> None:
        super().__init__()
        self.req_count = self.resp_count = 0
        self.req_bytes = self.resp_bytes = 0
        self.resp_to: collections.Counter = collections.Counter()
        self.resp_from: collections.Counter = collections.Counter()
        self.ntp_req_count = self.ntp_resp_count = 0
        self.ntp_req_bytes = self.ntp_resp_bytes = 0

    def _observe(self, ev: Event) -> None:
        if ev.proto != "UDP":
            return
        if ev.dport == 53:
            self.req_count += 1
            self.req_bytes += ev.length
        elif ev.sport == 53:
            self.resp_count += 1
            self.resp_bytes += ev.length
            if ev.ip_dst:
                self.resp_to[ev.ip_dst] += 1
            if ev.ip_src:
                self.resp_from[ev.ip_src] += 1
        if ev.dport == 123:
            self.ntp_req_count += 1
            self.ntp_req_bytes += ev.payload_len
        elif ev.sport == 123:
            self.ntp_resp_count += 1
            self.ntp_resp_bytes += ev.payload_len

    def _finalize(self) -> None:
        factor = self.resp_bytes / self.req_bytes if self.req_bytes else 0.0
        ntp_factor = self.ntp_resp_bytes / self.ntp_req_bytes if self.ntp_req_bytes else 0.0
        victim = self.resp_to.most_common(1)
        self._factor = factor
        self._victim = victim[0][0] if victim else None
        self._victim_share = (victim[0][1] / self.resp_count) if (victim and self.resp_count) else 0.0
        self._metrics = {
            "Solicitudes UDP/53": self.req_count,
            "Respuestas UDP/53": self.resp_count,
            "Bytes solicitud": self.req_bytes,
            "Bytes respuesta": self.resp_bytes,
            "Factor de amplificación": f"{factor:.2f}x",
            "Víctima (más respuestas)": f"{self._victim} ({self._victim_share*100:.0f}% de respuestas)",
            "Reflectores": dict(self.resp_from),
            "Solicitudes NTP/123": self.ntp_req_count,
            "Respuestas NTP/123": self.ntp_resp_count,
            "Bytes solicitud NTP": self.ntp_req_bytes,
            "Bytes respuesta NTP": self.ntp_resp_bytes,
            "Factor NTP UDP": f"{ntp_factor:.2f}x",
        }

    def _build(self) -> None:
        if self._factor >= 2.0 and self._victim_share >= 0.6 and self.resp_count >= 10:
            self._alerts.append(Alert(
                self.rule_id, self.case, self.severity,
                f"Reflexión/amplificación UDP: factor {self._factor:.1f}x, "
                f"{self.resp_count} respuestas concentradas en {self._victim} "
                f"({self._victim_share*100:.0f}%).",
                evidence={"factor": round(self._factor, 2), "victim": self._victim,
                          "responses": self.resp_count},
            ))
        self._finding = Finding(
            identificador="CASO-06-VIVO",
            origen_destino=f"reflector 192.168.50.53:53 → víctima {self._victim}",
            observacion=f"{self.resp_count} respuestas UDP/53 ({self.resp_bytes} B) frente a "
                        f"{self.req_count} solicitudes ({self.req_bytes} B); factor {self._factor:.1f}x.",
            hipotesis="Reflexión con origen falsificado = víctima; el reflector amplifica la respuesta.",
            alternativas_benignas="Ráfaga legítima de consultas DNSSEC o respuestas grandes solicitadas.",
            validacion="Correlación solicitud/respuesta por cliente; asimetría de bytes; destino concentrado.",
            severidad="Alta: agota el enlace de la víctima.",
            accion="RRL y ACL en el resolver; filtrado anti-spoofing (BCP 38/uRPF) en el borde de red.",
        )


class Caso8PortScan(Detector):
    rule_id, name, case, severity = "LAB-08", "Escaneo de puertos", "caso8", "media"

    def __init__(self) -> None:
        super().__init__()
        self.syn = 0
        self.rst = 0
        self.ports_by_src: dict[str, list[int]] = collections.defaultdict(list)
        self.open_ports: set[int] = set()

    def _observe(self, ev: Event) -> None:
        if ev.proto != "TCP" or ev.flags is None:
            return
        if ev.flags == SYN_ONLY:
            self.syn += 1
            self.ports_by_src[ev.ip_src].append(ev.dport)
        elif ev.flags == SYN_ACK:
            self.open_ports.add(ev.sport)
        elif ev.flags & RST:
            self.rst += 1

    def _finalize(self) -> None:
        all_ports = [p for ports in self.ports_by_src.values() for p in ports]
        ordered = all_ports == sorted(all_ports)
        self._metrics = {
            "SYN enviados": self.syn,
            "Puertos destino distintos": len(set(all_ports)),
            "Rango de puertos": f"{min(all_ports)}-{max(all_ports)}" if all_ports else "-",
            "Orden": "secuencial ascendente" if ordered else "no secuencial",
            "RST/ACK (cerrado)": self.rst,
            "SYN/ACK (abierto)": len(self.open_ports),
            "Puertos abiertos": sorted(self.open_ports),
        }
        self._max_ports_one_src = max((len(set(p)) for p in self.ports_by_src.values()), default=0)

    def _build(self) -> None:
        if self._max_ports_one_src >= 20:
            self._alerts.append(Alert(
                self.rule_id, self.case, self.severity,
                f"Escaneo de puertos: un origen contactó {self._max_ports_one_src} puertos distintos; "
                f"{len(self.open_ports)} abiertos.",
                evidence={"syn": self.syn, "open_ports": sorted(self.open_ports)},
            ))
        self._finding = Finding(
            identificador="CASO-08-VIVO",
            origen_destino=f"{list(self.ports_by_src)} → 192.168.50.20 (TCP)",
            observacion=f"{self.syn} SYN a {self._metrics['Puertos destino distintos']} puertos; "
                        f"{self.rst} RST/ACK; {len(self.open_ports)} SYN/ACK.",
            hipotesis="Barrido de puertos con herramienta automática (orden secuencial, intervalo regular).",
            alternativas_benignas="Escáner de vulnerabilidades autorizado o monitor de disponibilidad.",
            validacion="tcp.flags.syn==1 && tcp.flags.ack==0; puertos únicos por origen y razón RST/SYN-ACK.",
            severidad="Media: reconocimiento, sin explotación observada.",
            accion="Reducir superficie, alertar ante patrones repetidos y bloqueo temporal con revisión humana.",
        )
