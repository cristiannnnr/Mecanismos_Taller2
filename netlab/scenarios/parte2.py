"""Parte II — vista de red en vivo del sistema de rastreo por consentimiento.

Levanta el backend FastAPI existente (sin tocar su lógica) desde un directorio
desechable y en modo demo (Twilio vacío, SQLite nueva), captura su tráfico de
loopback y ejercita la API completa, verificando los controles de acceso (403
sin token y con el rastreo pausado). No lee ni imprime el ``.env``.
"""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time

import httpx

from .. import config
from ..detect.base import Finding
from .base import Phase, Scenario

BACKEND = config.REPO_ROOT / "parte2" / "backend"


class Parte2Tracking(Scenario):
    case = "parte2"
    title = "Parte II — rastreo por consentimiento (vista de red)"
    use_mirror = False
    capture_iface = "lo"
    capture_netns = None  # el agente corre en el mismo namespace que el backend

    def __init__(self, **kw):
        super().__init__(**kw)
        self._backend: subprocess.Popen | None = None
        self._result: dict = {}
        self._workdir = tempfile.mkdtemp(prefix="parte2_")

    def total_capture_seconds(self) -> float:
        return min(90.0, 25.0 * self.time_scale)

    def setup(self) -> None:
        # En un namespace nuevo, lo nace DOWN: hay que levantarlo para 127.0.0.1.
        subprocess.run(["ip", "link", "set", "lo", "up"], capture_output=True)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(BACKEND) + os.pathsep + env.get("PYTHONPATH", "")
        # Forzar modo demo sin leer el .env: variables vacías que load_dotenv
        # (override=False) no reemplazará.
        env["TWILIO_ACCOUNT_SID"] = ""
        env["TWILIO_AUTH_TOKEN"] = ""
        env["TWILIO_FROM"] = ""
        env["SECRET_KEY"] = "netlab-demo-key-no-produccion"
        self._backend = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1",
             "--port", "8000", "--log-level", "warning"],
            cwd=self._workdir, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self._wait_backend()

    def _wait_backend(self, timeout: float = 12.0) -> None:
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            try:
                httpx.get("http://127.0.0.1:8000/openapi.json", timeout=1)
                return
            except httpx.HTTPError:
                time.sleep(0.3)

    def phase_flow(self) -> None:
        from ..tools.parte2_client import run
        self._result = run("http://127.0.0.1:8000")

    def build_phases(self) -> list[Phase]:
        return [Phase("flujo API", "registro, OTP, ubicación, geofence, controles", self.phase_flow,
                      self._assert_flow)]

    def _assert_flow(self):
        r = self._result.get("resumen", {})
        ok = r.get("ok") and r.get("403_controles_acceso", 0) >= 2 and r.get("ws_push_ok")
        return bool(ok), (f"flujo OK={r.get('ok')}, controles 403={r.get('403_controles_acceso')}/2, "
                          f"WebSocket empuja las 2 ubicaciones={r.get('ws_push_ok')}")

    def cleanup(self) -> None:
        super().cleanup()
        if self._backend and self._backend.poll() is None:
            self._backend.send_signal(signal.SIGTERM)
            try:
                self._backend.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._backend.kill()

    def analyze(self):
        events = self._load_events()
        http_pkts = sum(1 for e in events if e.get("dport") == 8000 or e.get("sport") == 8000)
        steps = self._result.get("steps", [])
        metrics = {
            "Paquetes de loopback capturados": len(events),
            "Paquetes de la API (puerto 8000)": http_pkts,
            "Pasos de la API": len(steps),
            "Controles de acceso 403": self._result.get("resumen", {}).get("403_controles_acceso"),
            "Flujo": {s["paso"]: f"HTTP {s['status']} {s['detalle']}" for s in steps},
        }
        self._finding = Finding(
            identificador="PARTE2-VIVO",
            origen_destino="cliente httpx → backend FastAPI 127.0.0.1:8000 (loopback)",
            observacion=f"{len(steps)} pasos de API ejercitados; "
                        f"{self._result.get('resumen', {}).get('403_controles_acceso')} controles 403 verificados; "
                        f"{http_pkts} paquetes de la API capturados.",
            hipotesis="Sistema de rastreo por consentimiento funcionando de extremo a extremo en modo demo.",
            alternativas_benignas="N/A (prueba funcional autorizada con número ficticio).",
            validacion="Flujo httpx (register→verify→update→current/stats/history→geofence→toggle); captura en lo.",
            severidad="Informativa: prototipo; revisión de seguridad pendiente antes de uso real.",
            accion="Usar solo con números de prueba; endurecer según la revisión de seguridad del informe.",
        )
        self._last_metrics = metrics
        self._last_alerts = []
        return metrics, []
