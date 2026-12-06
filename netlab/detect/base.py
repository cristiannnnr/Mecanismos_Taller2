"""Clase base de los detectores y utilidades comunes (entropía, alertas, fichas)."""
from __future__ import annotations

import collections
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..core.events import Event


def shannon_entropy(data: bytes | str) -> float:
    """Entropía de Shannon en bits por símbolo."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass
class Alert:
    rule_id: str
    case: str
    severity: str            # baja | media | alta
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    requires_human_review: bool = True
    ts: float = 0.0

    def to_json(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id, "case": self.case, "severity": self.severity,
            "summary": self.summary, "evidence": self.evidence,
            "requires_human_review": self.requires_human_review, "ts": self.ts,
        }


@dataclass
class Finding:
    """Ficha de hallazgo con el formato de la sección 7 de la guía."""

    identificador: str
    origen_destino: str
    observacion: str
    hipotesis: str
    alternativas_benignas: str
    validacion: str
    severidad: str
    accion: str
    integridad: str = ""
    fecha_hora: str = ""

    def __post_init__(self) -> None:
        if not self.fecha_hora:
            self.fecha_hora = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    def to_json(self) -> dict[str, Any]:
        return {
            "identificador": self.identificador, "fecha_hora": self.fecha_hora,
            "origen_destino": self.origen_destino, "observacion": self.observacion,
            "hipotesis": self.hipotesis, "alternativas_benignas": self.alternativas_benignas,
            "validacion": self.validacion, "severidad": self.severidad,
            "accion": self.accion, "integridad": self.integridad,
        }

    def render(self) -> str:
        rows = [
            ("Identificador", self.identificador),
            ("Fecha/hora", self.fecha_hora),
            ("Origen/destino", self.origen_destino),
            ("Observación", self.observacion),
            ("Hipótesis", self.hipotesis),
            ("Alternativas benignas", self.alternativas_benignas),
            ("Validación", self.validacion),
            ("Severidad", self.severidad),
            ("Acción", self.accion),
            ("Integridad", self.integridad or "(pendiente: se completa al cerrar la evidencia)"),
        ]
        width = max(len(k) for k, _ in rows)
        return "\n".join(f"  {k:<{width}} : {v}" for k, v in rows)


class Detector:
    """Base de todos los detectores.

    Subclase: define ``rule_id``, ``name``, ``case``, ``severity`` e implementa
    ``feed`` (acumular por evento), ``_finalize`` (calcular métricas) y
    ``_build`` (producir alertas y la ficha de hallazgo).
    """

    rule_id: str = "LAB-00"
    name: str = "detector base"
    case: str = "caso0"
    severity: str = "media"

    def __init__(self) -> None:
        self.events_seen = 0
        self._first_ts: float | None = None
        self._last_ts: float | None = None
        self._finalized = False
        self._alerts: list[Alert] = []
        self._metrics: dict[str, Any] = {}
        self._finding: Finding | None = None

    # ── API ───────────────────────────────────────────────────────────────────
    def feed(self, ev: Event) -> None:
        self.events_seen += 1
        if self._first_ts is None:
            self._first_ts = ev.ts
        self._last_ts = ev.ts
        self._finalized = False
        self._observe(ev)

    @property
    def duration(self) -> float:
        if self._first_ts is None or self._last_ts is None:
            return 0.0
        return self._last_ts - self._first_ts

    def finalize(self) -> None:
        if self._finalized:
            return
        self._finalize()
        self._build()
        self._finalized = True

    def metrics(self) -> dict[str, Any]:
        self.finalize()
        return self._metrics

    def alerts(self) -> list[Alert]:
        self.finalize()
        return self._alerts

    def finding(self) -> Finding | None:
        self.finalize()
        return self._finding

    def render_report(self) -> str:
        self.finalize()
        lines = [f"Detector {self.rule_id} — {self.name}", "-" * 60]
        for k, v in self._metrics.items():
            lines.append(f"  {k:<28}: {v}")
        if self._alerts:
            lines.append("")
            lines.append("Alertas:")
            for a in self._alerts:
                flag = " [requiere revisión humana]" if a.requires_human_review else ""
                lines.append(f"  [{a.severity.upper()}] {a.rule_id}: {a.summary}{flag}")
        else:
            lines.append("")
            lines.append("Alertas: ninguna (tráfico dentro de lo esperado).")
        if self._finding is not None:
            lines.append("")
            lines.append("Ficha de hallazgo:")
            lines.append(self._finding.render())
        return "\n".join(lines)

    # ── A implementar por las subclases ────────────────────────────────────────
    def _observe(self, ev: Event) -> None:  # pragma: no cover - abstracto
        raise NotImplementedError

    def _finalize(self) -> None:  # pragma: no cover - abstracto
        raise NotImplementedError

    def _build(self) -> None:  # pragma: no cover - abstracto
        raise NotImplementedError
