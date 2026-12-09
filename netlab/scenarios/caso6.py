"""Caso 6 — Reflexión DNS y comprobación NTP estándar dentro del laboratorio.

Fases DNS: línea base, evento de reflexión acotado y mitigación RRL.
Fases NTP: línea base, carga normal limitada, limitación nft, recuperación y
verificación. NTP usa solicitudes cliente estándar, sin suplantación ni amplificación.

El flujo NTP no falsifica orígenes, no usa mensajes de control y no amplifica. Tanto
el cliente como el servidor exigen ejecutarse en namespaces del lab.

El filtrado anti-spoofing (BCP 38 / uRPF) es un control del proveedor de red y NO se
simula aquí: dentro de una misma LAN conmutada ningún filtro L3 del servidor puede
saber que el origen de una consulta es falso.
"""
from __future__ import annotations

import re
import struct
import time

from ..net import PcapReader, decode
from ..net.packet import UDPSeg
from .base import Phase, Scenario

MIT_TXID = 0xF000   # dns.id >= MIT_TXID marca la reflexión posterior a la mitigación
MIT_RATE = 40.0
MIT_COUNT = 60
NTP_COUNT = 5
NTP_RATE = 2.0
NTP_LOAD_COUNT = 20
NTP_LOAD_RATE = 10.0
NTP_MIT_COUNT = 40
NTP_MIT_RATE = 20.0
NTP_VERIFY_COUNT = 5
NTP_TOTAL_REQUESTS = NTP_COUNT + NTP_LOAD_COUNT + NTP_MIT_COUNT + NTP_VERIFY_COUNT
NTP_SERVER_MAX_REQUESTS = 80
NTP_STAGE_PORTS = {
    "baseline": 51231,
    "load": 51232,
    "mitigation": 51233,
    "recovery": 51234,
}


class Caso6UdpReflex(Scenario):
    case = "caso6"
    title = "Reflexión DNS y verificación NTP segura (lab)"

    def __init__(self, protocol: str = "both", **kw):
        if protocol not in ("dns", "ntp", "both"):
            raise ValueError("protocol debe ser 'dns', 'ntp' o 'both'")
        super().__init__(**kw)
        self.protocol = protocol
        self.title = {
            "dns": "Reflexión DNS y mitigación (lab)",
            "ntp": "Verificación NTP segura (lab)",
            "both": "Reflexión DNS y verificación NTP segura (lab)",
        }[protocol]
        self.count = 40 if self.quick else 80
        self.rate = 20.0
        self.amplify = 6
        self._mit_requests = 0
        self._mit_to_victim = 0
        self._ntp_results = {}
        self._ntp_limit_applied = False
        self._ntp_limit_installed = False

    def total_capture_seconds(self) -> float:
        ntp_seconds = (
            NTP_COUNT / NTP_RATE + NTP_LOAD_COUNT / NTP_LOAD_RATE
            + NTP_MIT_COUNT / NTP_MIT_RATE + NTP_VERIFY_COUNT / NTP_RATE
        )
        return min(120.0, (self.count / self.rate + ntp_seconds + 20.0) * self.time_scale)

    def setup(self) -> None:
        if self.protocol in ("dns", "both"):
            self.node_python("lab-dns", "netlab.services.dns_server",
                             "--bind", "192.168.50.53", "--port", "53", "--duration", "70",
                             "--amplify", str(self.amplify), background=True, service=True)
        if self.protocol in ("ntp", "both"):
            self.node_python("lab-dns", "netlab.services.ntp_server",
                             "--bind", "192.168.50.53", "--duration", "90",
                             "--max-requests", str(NTP_SERVER_MAX_REQUESTS),
                             background=True, service=True)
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

    def _run_ntp_probe(self, stage: str, count: int, rate: float, allow_loss: bool = False):
        argv = [
            "lab-analyst", "netlab.tools.ntp_probe",
            "--dst", "192.168.50.53", "--count", str(count), "--rate", str(rate),
            "--source-port", str(NTP_STAGE_PORTS[stage]),
        ]
        if allow_loss:
            argv.append("--allow-loss")
        result = self.node_python(*argv)
        if result.returncode:
            raise RuntimeError(
                f"la fase NTP {stage} falló: {result.stderr.strip() or result.stdout.strip()}"
            )
        match = re.search(r"solicitudes=(\d+) respuestas=(\d+)", result.stdout)
        if not match:
            raise RuntimeError(f"salida inválida de la sonda NTP en la fase {stage}")
        sent, received = map(int, match.groups())
        self._ntp_results[stage] = (sent, received)
        return sent, received

    def phase_ntp_baseline(self) -> None:
        self._run_ntp_probe("baseline", NTP_COUNT, NTP_RATE)

    def phase_ntp_load(self) -> None:
        self._run_ntp_probe("load", NTP_LOAD_COUNT, NTP_LOAD_RATE)

    def phase_ntp_mitigation(self) -> None:
        server = "lab-dns"
        commands = [
            ["nft", "add", "table", "inet", "ntp_demo"],
            ["nft", "add", "chain", "inet", "ntp_demo", "input",
             "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"],
            ["nft", "add", "rule", "inet", "ntp_demo", "input", "udp", "dport", "123",
             "limit", "rate", "5/second", "burst", "5", "packets", "counter", "accept"],
            ["nft", "add", "rule", "inet", "ntp_demo", "input", "udp", "dport", "123",
             "counter", "drop"],
        ]
        for command in commands:
            result = self.node_exec(server, command)
            if result.returncode:
                raise RuntimeError(f"no se pudo instalar el límite NTP: {result.stderr.strip()}")
        listed = self.node_exec(server, ["nft", "list", "table", "inet", "ntp_demo"])
        if listed.returncode or "limit rate 5/second" not in listed.stdout:
            raise RuntimeError("no se pudo verificar el límite NTP de 5 paquetes/s")
        self._ntp_limit_applied = True
        self._ntp_limit_installed = True
        self._run_ntp_probe("mitigation", NTP_MIT_COUNT, NTP_MIT_RATE, allow_loss=True)

    def phase_ntp_recovery(self) -> None:
        result = self.node_exec("lab-dns", ["nft", "delete", "table", "inet", "ntp_demo"])
        if result.returncode:
            raise RuntimeError(f"no se pudo retirar el límite NTP: {result.stderr.strip()}")
        self._ntp_limit_applied = False
        self._run_ntp_probe("recovery", NTP_VERIFY_COUNT, NTP_RATE)

    def _assert_ntp_baseline(self):
        return self._assert_ntp_stage("baseline", NTP_COUNT, NTP_COUNT)

    def _assert_ntp_load(self):
        return self._assert_ntp_stage("load", NTP_LOAD_COUNT, NTP_LOAD_COUNT)

    def _assert_ntp_mitigation(self):
        sent, received = self._ntp_results.get("mitigation", (0, 0))
        ok = (
            self._ntp_limit_installed
            and not self._ntp_limit_applied
            and sent == NTP_MIT_COUNT
            and 0 < received < sent
        )
        return ok, (
            f"NTP limitado: {sent} solicitudes normales, {received} respuestas; "
            f"regla 5/s aplicada y retirada"
        )

    def _assert_ntp_recovery(self):
        return self._assert_ntp_stage("recovery", NTP_VERIFY_COUNT, NTP_VERIFY_COUNT)

    def _assert_ntp_stage(self, stage: str, expected_sent: int, expected_received: int):
        sent, received = self._ntp_results.get(stage, (0, 0))
        ok = sent == expected_sent and received == expected_received
        return ok, f"NTP {stage}: {sent} solicitudes, {received} respuestas"

    def _assert_ntp(self):
        metrics = getattr(self, "_last_metrics", {})
        requests = metrics.get("Solicitudes NTP/123", 0)
        responses = metrics.get("Respuestas NTP/123", 0)
        request_bytes = metrics.get("Bytes solicitud NTP", 0)
        response_bytes = metrics.get("Bytes respuesta NTP", 0)
        factor = metrics.get("Factor NTP UDP", "0.00x")
        expected_responses = sum(received for _, received in self._ntp_results.values())
        ok = (
            requests == NTP_TOTAL_REQUESTS
            and responses == expected_responses
            and response_bytes == responses * 48
            and request_bytes == requests * 48
            and float(factor.rstrip("x")) <= 1.0
            and 0 < responses < requests
        )
        return ok, (
            f"NTP: {requests} solicitudes, {responses} respuestas; "
            f"{request_bytes}/{response_bytes} B, factor={factor}"
        )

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
        phases = []
        if self.protocol in ("dns", "both"):
            phases.extend([
                Phase("línea base", "resolver amplificador + consultas benignas", self.phase_baseline),
                Phase("evento", f"reflexión x{self.count} (víctima=.10)",
                      self.phase_event, self._assert_event),
                Phase("mitigación", f"RRL nft: máx. 5 consultas/s; reflexión x{MIT_COUNT} a {MIT_RATE:g}/s",
                      self.phase_mitigation, self._assert_mitigation),
            ])
        if self.protocol in ("ntp", "both"):
            phases.extend([
                Phase("NTP línea base", f"{NTP_COUNT} consultas estándar a {NTP_RATE:g}/s",
                      self.phase_ntp_baseline, self._assert_ntp_baseline),
                Phase("NTP carga normal", f"{NTP_LOAD_COUNT} consultas estándar a {NTP_LOAD_RATE:g}/s",
                      self.phase_ntp_load, self._assert_ntp_load),
                Phase("NTP limitación", f"{NTP_MIT_COUNT} consultas; máximo 5 respuestas/s",
                      self.phase_ntp_mitigation, self._assert_ntp_mitigation),
                Phase("NTP recuperación", f"{NTP_VERIFY_COUNT} consultas después de retirar el límite",
                      self.phase_ntp_recovery, self._assert_ntp_recovery),
                Phase("NTP verificación", "conteo total, payload y ausencia de amplificación",
                      lambda: None, self._assert_ntp),
            ])
        return phases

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
