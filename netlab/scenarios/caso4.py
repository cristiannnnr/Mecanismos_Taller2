"""Caso 4 — Detección de anomalías con IA/ML sobre tráfico en vivo.

Genera una sesión con tráfico benigno y luego ráfagas de ataque (SYN flood,
inundación ICMP, escaneo), captura todo, extrae por (host, ventana de 1 s) las
7 características del informe y las evalúa con una línea base z-score robusta y
un Isolation Forest. El modelo prioriza; la decisión final es humana.
"""
from __future__ import annotations

import time

from ..detect.base import Finding
from .base import Phase, Scenario


class Caso4Anomalias(Scenario):
    case = "caso4"
    title = "Detección de anomalías IA/ML sobre características en vivo"

    def __init__(self, **kw):
        super().__init__(**kw)
        self._ml: dict = {}

    def total_capture_seconds(self) -> float:
        return min(120.0, 40.0 * self.time_scale)

    def setup(self) -> None:
        self.node_python("lab-web", "netlab.services.listeners",
                         "--ports", "22,80,443,3306,8080", "--mode", "banner", "--duration", "70",
                         background=True, service=True)
        self.node_python("lab-dns", "netlab.services.dns_server",
                         "--bind", "192.168.50.53", "--port", "53", "--duration", "70",
                         background=True, service=True)
        time.sleep(1.2)

    def phase_benign(self) -> None:
        # Varios segundos de tráfico normal y de baja intensidad.
        for _ in range(4):
            self.node_python("lab-analyst", "netlab.tools.dns_gen",
                             "--dst", "192.168.50.53", "--mode", "benign", "--rate", "3", "--count", "3")
            self.node_exec("lab-analyst", ["timeout", "2", "bash", "-c",
                           "echo > /dev/tcp/192.168.50.20/80"])
            self.node_exec("lab-gen", ["ping", "-c", "2", "-i", "0.4", "-W", "1", "192.168.50.20"])
            time.sleep(0.3)

    def phase_attacks(self) -> None:
        # Ráfagas cortas que crean ventanas anómalas de distintos subtipos.
        self.node_python("lab-gen", "netlab.tools.synflood",
                         "--dst", "192.168.50.20", "--dport", "80", "--rate", "600", "--count", "600")
        self.node_python("lab-gen", "netlab.tools.synscan",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--max-port", "200", "--extra", "3306,8080", "--rate", "600")
        self.node_python("lab-gen", "netlab.tools.icmp_gen",
                         "--src", "192.168.50.100", "--dst", "192.168.50.20",
                         "--rate", "7.5", "--count", "20", "--size", "1472", "--mode", "flood")

    def build_phases(self) -> list[Phase]:
        return [
            Phase("línea base", "tráfico benigno (DNS/HTTP/ICMP)", self.phase_benign),
            Phase("ataques", "ráfagas SYN flood / escaneo / ICMP", self.phase_attacks),
            Phase("evaluación", "extracción de características y ML", lambda: None, self._assert_ml),
        ]

    def _assert_ml(self):
        ml = self._ml
        if not ml.get("ok"):
            return False, f"ML no evaluado: {ml.get('reason')}"
        ok = ml.get("anomalías_iforest", 0) >= 1 and ml.get("n_benign_train", 0) >= 3
        return ok, (f"ventanas={ml.get('n_windows')}, benignas(train)={ml.get('n_benign_train')}, "
                    f"anomalías IForest={ml.get('anomalías_iforest')}, z-score={ml.get('anomalías_zscore')}")

    # Caso 4 no usa un detector de paquetes: corre el modelo ML sobre las ventanas.
    def analyze(self):
        from ..ml import evaluate, extract_windows

        events = self._load_events()
        rows = extract_windows(events, window_s=1.0)
        self._ml = evaluate(rows)
        top = self._ml.get("top", [])
        metrics = {
            "Ventanas (host×1s)": self._ml.get("n_windows"),
            "Ventanas benignas (entrenamiento)": self._ml.get("n_benign_train"),
            "Anomalías Isolation Forest": self._ml.get("anomalías_iforest"),
            "Anomalías línea base z-score": self._ml.get("anomalías_zscore"),
            "Top anómalas (host/ventana/score)": [
                f"{w['host']} w{w['window']} IF={w['iforest_score']} z={w['z_score']}" for w in top[:5]
            ],
        }
        self._finding = Finding(
            identificador="CASO-04-VIVO",
            origen_destino="características por host/ventana extraídas de la captura del lab",
            observacion=f"{self._ml.get('n_windows')} ventanas; "
                        f"{self._ml.get('anomalías_iforest')} anómalas (IForest), "
                        f"{self._ml.get('anomalías_zscore')} (z-score).",
            hipotesis="Desviación sostenida de la línea base en ventanas con ráfagas (SYN/escaneo/ICMP).",
            alternativas_benignas="Cambios legítimos de carga, respaldos, picos de clientes.",
            validacion="7 características por host/ventana; z-score robusto (|z|>3,5) e Isolation Forest.",
            severidad="Media: señal de triage, no prueba de ataque.",
            accion="Revisión humana de cada ventana anómala; no bloquear solo por el score; vigilar deriva del modelo.",
        )
        self._last_metrics = metrics
        self._last_alerts = []
        return metrics, []
