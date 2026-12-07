"""Caso 3 — Exposición de servicios HTTP/FTP y heredados.

Fases:
1. Inventario: el servidor expone servicios heredados (banners); se inventaría
   por conexión y se calcula la matriz de riesgo (impacto × probabilidad).
2. Credenciales en claro: intentos de login FTP visibles en la captura.
3. Mitigación: ``nft`` cierra FTP (21), Telnet (23) y la consola (8080).
4. Verificación: el reinventario confirma que esos puertos ya no responden.

Los simuladores son banners benignos: no hay vulnerabilidades reales ni puerta
trasera; las versiones se eligen por tener CVE públicos para razonar el riesgo.
"""
from __future__ import annotations

import json
import sys
import time

from ..detect.base import Finding
from .base import Phase, Scenario

LEGACY_PORTS = [21, 22, 23, 25, 80, 443, 445, 3306, 8080, 8443]
REMOVE = [21, 23, 8080]


class Caso3Servicios(Scenario):
    case = "caso3"
    title = "Exposición de servicios heredados e inventario de riesgo"

    def __init__(self, **kw):
        super().__init__(**kw)
        self.inv_before: dict = {}
        self.inv_after: dict = {}

    def total_capture_seconds(self) -> float:
        return min(120.0, 25.0 * self.time_scale)

    def setup(self) -> None:
        ports = ",".join(str(p) for p in LEGACY_PORTS)
        self.node_python("lab-web", "netlab.services.listeners",
                         "--ports", ports, "--mode", "banner", "--duration", "60",
                         background=True, service=True)
        time.sleep(1.2)

    def _inventory(self) -> dict:
        # sys.executable (no "python"): no depende de que el .venv esté activado en el PATH.
        r = self.node_exec("lab-analyst", [sys.executable, "-m", "netlab.tools.inventory",
                           "--host", "192.168.50.20", "--ports", ",".join(str(p) for p in LEGACY_PORTS)])
        try:
            return json.loads(getattr(r, "stdout", "") or "{}")
        except json.JSONDecodeError:
            return {}

    def phase_inventory(self) -> None:
        self.inv_before = self._inventory()

    def phase_cleartext(self) -> None:
        # Intentos de login FTP en texto claro (visibles en la captura).
        script = ('for i in 1 2 3 4 5; do '
                  'exec 3<>/dev/tcp/192.168.50.20/21 || continue; '
                  'printf "USER admin\\r\\nPASS secreto123\\r\\n" >&3; '
                  'head -c 64 <&3 >/dev/null 2>&1; exec 3<&-; done')
        self.node_exec("lab-analyst", ["timeout", "6", "bash", "-c", script])

    def phase_mitigation(self) -> None:
        web = "lab-web"
        self.node_exec(web, ["nft", "add", "table", "inet", "lab"])
        self.node_exec(web, ["nft", "add", "chain", "inet", "lab", "input",
                             "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"])
        for p in REMOVE:
            self.node_exec(web, ["nft", "add", "rule", "inet", "lab", "input",
                                 "tcp", "dport", str(p), "drop"])

    def phase_verify(self) -> None:
        self.inv_after = self._inventory()

    def _open(self, inv: dict) -> set:
        return set(inv.get("open_ports", []))

    def _assert_inventory(self):
        openp = self._open(self.inv_before)
        ok = {21, 80, 3306, 8080}.issubset(openp)
        return ok, f"puertos abiertos (antes)={sorted(openp)}"

    def _assert_remediation(self):
        before, after = self._open(self.inv_before), self._open(self.inv_after)
        closed = set(REMOVE) & before - after
        ok = set(REMOVE).isdisjoint(after)
        return ok, f"cerrados tras mitigación={sorted(closed)}; abiertos (después)={sorted(after)}"

    def build_phases(self) -> list[Phase]:
        return [
            Phase("inventario", "connect + banner + matriz de riesgo", self.phase_inventory, self._assert_inventory),
            Phase("credenciales en claro", "intentos FTP USER/PASS visibles", self.phase_cleartext),
            Phase("mitigación", "nft cierra 21/23/8080", self.phase_mitigation),
            Phase("verificación", "reinventario sin puertos removidos", self.phase_verify, self._assert_remediation),
        ]

    # Caso 3 no usa un detector de paquetes: construye su propia ficha.
    def analyze(self):
        servicios = self.inv_before.get("servicios", [])
        riesgos = {s["port"]: s.get("riesgo") for s in servicios if s.get("open") and "riesgo" in s}
        criticos = sorted((p for p, r in riesgos.items() if r and r >= 16))
        metrics = {
            "Puertos abiertos (antes)": sorted(self._open(self.inv_before)),
            "Puertos abiertos (después)": sorted(self._open(self.inv_after)),
            "Riesgo por puerto (I×P)": riesgos,
            "Servicios críticos (≥16)": criticos,
            "Banners": {s["port"]: s.get("banner", "")[:40] for s in servicios if s.get("open")},
        }
        self._finding = Finding(
            identificador="CASO-03-VIVO",
            origen_destino="lab-analyst 192.168.50.10 → lab-web 192.168.50.20 (inventario autorizado)",
            observacion=f"{len(self._open(self.inv_before))} servicios expuestos; "
                        f"críticos (riesgo≥16): {criticos}; FTP/Telnet en texto claro.",
            hipotesis="Servicios heredados sin necesidad operativa, con cifrado ausente o versiones con CVE.",
            alternativas_benignas="Servicios legítimos; estar en escucha no implica ser alcanzable si el firewall filtra.",
            validacion="Inventario por conexión y banner; matriz impacto×probabilidad; captura de credenciales en claro.",
            severidad="Media-alta: exposición con riesgo priorizable.",
            accion="Cerrar FTP/Telnet/consola, atar servicios locales a loopback, preferir SFTP/HTTPS, MFA y parcheo.",
        )
        self._last_metrics = metrics
        self._last_alerts = []
        return metrics, []
