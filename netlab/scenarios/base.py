"""Clase base de los escenarios: fases, ejecución en nodos y análisis.

Corre dentro del laboratorio (ya con la topología levantada). Arranca el puerto
espejo y el agente de captura, ejecuta las fases del caso (que lanzan servicios
y generadores en los nodos), detiene la captura, analiza el JSONL con el
detector del caso y escribe las evidencias.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .. import config
from ..capture import mirror
from ..report import Evidence
from .session import Session


@dataclass
class Phase:
    name: str
    note: str
    fn: Callable[[], None]
    asserts: Callable[[], tuple[bool, str]] | None = None


class Scenario:
    """Base de un caso. Las subclases definen ``build_phases`` y metadatos."""

    case = "caso0"
    title = "escenario base"
    capture_iface = mirror.SPAN_IF
    use_mirror = True       # False para capturar directamente en 'lo' (Parte II)
    capture_netns = config.LAB_BRIDGE  # namespace donde corre el agente de captura

    def __init__(self, variant: str | None = None, quick: bool = False, time_scale: float = 1.0,
                 ml: bool = False):
        self.variant = variant
        self.quick = quick
        self.time_scale = time_scale if time_scale > 0 else 1.0
        self.ml = ml
        self.session = Session(self.case)
        self.session.reset()
        self._children: list[subprocess.Popen] = []
        self._services: list[subprocess.Popen] = []
        self._agent: subprocess.Popen | None = None
        self.assert_results: list[tuple[str, bool, str]] = []

    # ── Escalado temporal ──────────────────────────────────────────────────────
    def scaled(self, seconds: float) -> float:
        base = seconds * self.time_scale
        return min(base, 2.0) if self.quick else base

    # ── Ejecución en nodos ──────────────────────────────────────────────────────
    def node_exec(self, node: str, argv: list[str], background: bool = False,
                  service: bool = False) -> subprocess.Popen | subprocess.CompletedProcess:
        full = ["ip", "netns", "exec", node, *argv]
        # stdin=DEVNULL: los comandos de los nodos nunca deben quedarse esperando teclado
        # (p. ej. 'openssl s_client' leería de la terminal y retrasaría cada llamada 3 s).
        if background:
            p = subprocess.Popen(full, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            (self._services if service else self._children).append(p)
            return p
        return subprocess.run(full, capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def node_python(self, node: str, module: str, *args: str, background: bool = False,
                    service: bool = False):
        return self.node_exec(node, [sys.executable, "-m", module, *args],
                              background=background, service=service)

    def sysctl(self, node: str, key: str, value: str) -> None:
        self.node_exec(node, ["sysctl", "-q", "-w", f"{key}={value}"])

    # ── Captura ──────────────────────────────────────────────────────────────────
    def start_capture(self, duration: float) -> None:
        if self.use_mirror:
            # Idempotente: en el lab persistente 'lab up' ya creó el espejo y repetirlo
            # duplicaría cada paquete capturado.
            mirror.run_setup(lambda cmd: subprocess.run(cmd, capture_output=True))
        agent_cmd = [sys.executable, "-m", "netlab.capture.agent",
                     "--iface", self.capture_iface, "--session", str(self.session.dir),
                     "--duration", str(duration)]
        if self.capture_netns:
            agent_cmd = ["ip", "netns", "exec", self.capture_netns, *agent_cmd]
        self._agent = subprocess.Popen(agent_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.6)  # dejar que el agente abra el socket antes del tráfico

    def stop_capture(self) -> None:
        if self._agent is not None:
            time.sleep(0.4)
            self._agent.send_signal(signal.SIGTERM)
            try:
                self._agent.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._agent.kill()

    # ── Ciclo de vida ──────────────────────────────────────────────────────────
    def set_phase(self, name: str, note: str, index: int, total: int) -> None:
        self.session.update_status(phase=name, note=note, phase_index=index, phase_total=total,
                                   meta={"title": self.title, "case": self.case})
        print(f"[{self.case}] fase {index}/{total}: {name} — {note}", flush=True)

    def build_phases(self) -> list[Phase]:  # pragma: no cover - abstracto
        raise NotImplementedError

    def total_capture_seconds(self) -> float:
        """Cota superior de duración de la captura (no se recorta en quick: debe
        cubrir todas las fases; el agente se detiene por SIGTERM al terminar)."""
        return min(120.0, 30.0 * self.time_scale)

    def setup(self) -> None:
        """Gancho para levantar servicios persistentes antes de las fases."""

    def analyze(self) -> tuple[dict, list[dict]]:
        """Lee el JSONL capturado y lo pasa por el detector del caso."""
        from ..detect import detector_for

        events = self._load_events()
        try:
            det = detector_for(self.case)
        except KeyError:
            return {}, []
        self._apply_payload_stats(det, events)
        for ev in events:
            det.feed(_dict_to_event(ev))
        det.finalize()
        metrics = {k: _jsonable(v) for k, v in det.metrics().items()}
        alerts = [a.to_json() for a in det.alerts()]
        self._finding = det.finding()
        return metrics, alerts

    def _apply_payload_stats(self, det, events) -> None:
        """Hook: algunos detectores (ICMP) necesitan estadísticas de payload que
        el evento no trae. Las subclases pueden sobreescribirlo."""

    def _load_events(self) -> list[dict]:
        if not self.session.live_jsonl.exists():
            return []
        out = []
        for ln in self.session.live_jsonl.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                out.append(json.loads(ln))
        return out

    def report(self, metrics: dict, alerts: list[dict], summary: str) -> dict:
        ev = Evidence(self.case)
        ev.adopt_pcap(self.session.pcap)
        ev.adopt_jsonl(self.session.live_jsonl)
        ev.plot_timeline(self._load_events(), title=f"{self.case} — {self.title}")
        finding = getattr(self, "_finding", None)
        if finding is not None:
            ev.write_finding(finding, metrics, alerts)
        ev.write_summary(summary)
        return ev.finalize()

    def _record_asserts(self, phases: list[Phase]) -> None:
        for ph in phases:
            if ph.asserts is not None:
                ok, msg = ph.asserts()
                self.assert_results.append((ph.name, ok, msg))

    def reset_lab_state(self) -> None:
        """Devuelve los nodos a un estado neutro: sin reglas nft y con SYN cookies por defecto.

        En el modo rootless cada ejecución parte de namespaces nuevos y esto no hace nada.
        En el laboratorio persistente (``--persistent``) los namespaces sobreviven entre
        casos, y sin este reinicio un caso heredaría las mitigaciones del anterior (p. ej.
        el bloqueo de ``caso8`` dejaría sin respuesta al siguiente escaneo).
        """
        for n in config.NODES.values():
            subprocess.run(["ip", "netns", "exec", n.name, "nft", "flush", "ruleset"],
                           capture_output=True)
        subprocess.run(["ip", "netns", "exec", config.NODES["web"].name, "sysctl", "-q", "-w",
                        "net.ipv4.tcp_syncookies=1"], capture_output=True)

    def cleanup(self) -> None:
        for p in self._children + self._services:
            try:
                p.send_signal(signal.SIGTERM)
            except Exception:  # noqa: BLE001
                pass
        time.sleep(0.2)
        for p in self._children + self._services:
            if p.poll() is None:
                try:
                    p.kill()
                except Exception:  # noqa: BLE001
                    pass
        self.reset_lab_state()

    def run(self) -> int:
        phases = self.build_phases()
        total = len(phases)
        rc = 0
        try:
            self.reset_lab_state()
            self.setup()
            self.start_capture(self.total_capture_seconds())
            for i, ph in enumerate(phases, 1):
                self.set_phase(ph.name, ph.note, i, total)
                ph.fn()
            self.stop_capture()
            metrics, alerts = self.analyze()
            self._record_asserts(phases)
            summary = self._summary_text(metrics, alerts)
            hashes = self.report(metrics, alerts, summary)
            self.session.update_status(phase="completado", note="evidencias escritas",
                                       phase_index=total, phase_total=total,
                                       metrics=metrics, alerts=alerts,
                                       meta={"title": self.title, "case": self.case})
            print(summary, flush=True)
            failed = [n for n, ok, _ in self.assert_results if not ok]
            rc = 1 if failed else 0
        finally:
            self.stop_capture()
            self.cleanup()
        return rc

    def _summary_text(self, metrics: dict, alerts: list[dict]) -> str:
        lines = [f"=== {self.case} — {self.title} ===",
                 f"variante={self.variant or 'base'} quick={self.quick} escala={self.time_scale}"]
        lines.append("")
        lines.append("Métricas:")
        for k, v in metrics.items():
            lines.append(f"  {k}: {v}")
        lines.append("")
        lines.append("Alertas:" if alerts else "Alertas: ninguna")
        for a in alerts:
            lines.append(f"  [{a.get('severity')}] {a.get('rule_id')}: {a.get('summary')}")
        lines.append("")
        lines.append("Aserciones de fase:")
        for name, ok, msg in self.assert_results:
            lines.append(f"  [{'OK' if ok else 'FALLA'}] {name}: {msg}")
        return "\n".join(lines)


# ── utilidades ────────────────────────────────────────────────────────────────
def _jsonable(v):
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, dict):
        return {str(k): _jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [_jsonable(x) for x in v]
    return str(v)


def _dict_to_event(d: dict):
    from ..core.events import Event

    fields = Event.__dataclass_fields__
    return Event(**{k: d.get(k) for k in fields if k in d})
