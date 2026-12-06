"""Caso 10 — Mensajería XMPP: interceptación y errores de TLS.

Levanta un servidor TLS real en lab-xmpp:5222 (perfil ``vulnerable`` por
defecto, o ``hardened`` con ``--variant hardened``) y lo audita desde el
analista. La captura muestra el handshake TLS (``tcp.port==5222``).

* vulnerable: certificado autofirmado y vencido ⇒ el checklist FALLA.
* hardened: certificado de CA de laboratorio vigente, TLS ≥ 1.2 ⇒ APROBADO.
"""
from __future__ import annotations

import json
import time

from ..detect.base import Finding
from .base import Phase, Scenario


class Caso10Xmpp(Scenario):
    case = "caso10"
    title = "XMPP y TLS: auditoría del transporte cifrado"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.profile = "hardened" if self.variant == "hardened" else "vulnerable"
        self._audit: dict = {}

    def total_capture_seconds(self) -> float:
        return min(90.0, 20.0 * self.time_scale)

    def setup(self) -> None:
        self.node_python("lab-xmpp", "netlab.services.xmpp_tls",
                         "--bind", "192.168.50.30", "--port", "5222",
                         "--profile", self.profile, "--duration", "40",
                         background=True, service=True)
        time.sleep(1.2)

    def phase_audit(self) -> None:
        r = self.node_exec("lab-analyst", ["python", "-m", "netlab.tools.tls_audit",
                           "--host", "192.168.50.30", "--port", "5222"])
        try:
            self._audit = json.loads(getattr(r, "stdout", "") or "{}")
        except json.JSONDecodeError:
            self._audit = {}

    def phase_handshake(self) -> None:
        # Un par de conexiones TLS más para que el handshake quede en la captura.
        for _ in range(2):
            self.node_exec("lab-analyst", ["timeout", "3", "openssl", "s_client",
                           "-connect", "192.168.50.30:5222", "-brief"])
            time.sleep(0.2)

    def _assert_audit(self):
        a = self._audit
        if not a.get("reachable"):
            return False, f"servidor no alcanzable: {a.get('error')}"
        verdict = a.get("veredicto")
        if self.profile == "vulnerable":
            ok = verdict == "FALLA" and a.get("expired") and a.get("self_signed")
            return ok, f"perfil vulnerable ⇒ veredicto={verdict}, vencido={a.get('expired')}, autofirmado={a.get('self_signed')}"
        ok = a.get("checks", {}).get("Certificado vigente") and a.get("checks", {}).get("Cadena de confianza (no autofirmado)")
        return bool(ok), f"perfil hardened ⇒ veredicto={verdict}, cert vigente y con cadena"

    def build_phases(self) -> list[Phase]:
        return [
            Phase("handshake", "conexiones TLS al servidor (captura 5222)", self.phase_handshake),
            Phase("auditoría", f"checklist TLS (perfil {self.profile})", self.phase_audit, self._assert_audit),
        ]

    def analyze(self):
        a = self._audit
        checks = a.get("checks", {})
        metrics = {
            "Perfil": self.profile,
            "Alcanzable": a.get("reachable"),
            "Versión TLS negociada": a.get("version"),
            "Suite": a.get("cipher"),
            "Subject": a.get("subject"),
            "Issuer": a.get("issuer"),
            "Vence": a.get("not_after"),
            "Vencido": a.get("expired"),
            "Autofirmado": a.get("self_signed"),
            "Checklist": checks,
            "Veredicto": a.get("veredicto"),
        }
        self._finding = Finding(
            identificador="CASO-10-VIVO",
            origen_destino="lab-analyst 192.168.50.10 → lab-xmpp 192.168.50.30:5222",
            observacion=f"Perfil {self.profile}: TLS {a.get('version')}, {'vencido' if a.get('expired') else 'vigente'}, "
                        f"{'autofirmado' if a.get('self_signed') else 'con cadena de CA'}; veredicto {a.get('veredicto')}.",
            hipotesis="Configuración TLS nunca endurecida (perfil vulnerable) o correcta (hardened).",
            alternativas_benignas="Entorno de pruebas con certificado interno; compatibilidad con clientes antiguos.",
            validacion="ssl.getpeercert + openssl s_client; verificación de vigencia, cadena, versión y suite.",
            severidad="Alta (vulnerable): confidencialidad de mensajes y credenciales.",
            accion="Exigir TLS 1.2+/1.3, certificado de CA vigente, cerrar consola HTTP, SCRAM; E2EE (OMEMO) según amenaza.",
        )
        self._last_metrics = metrics
        self._last_alerts = []
        return metrics, []
