"""Pipeline de correlación de alertas y cálculo del score (Caso 9).

``score = 40·(sev_max/5) + 30·(criticidad_activo/5) + 30·min(fuentes/3, 1)``

Cada incidente agrupa las señales que coinciden en el mismo activo y ventana, y
guarda los factores del score para que sea explicable. La decisión final es
humana (cola de revisión); no hay bloqueo automático.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Criticidad de los activos del laboratorio (1-5).
ASSET_CRITICALITY = {
    "192.168.50.20": 4,   # servidor web/pruebas
    "192.168.50.53": 3,   # resolver DNS
    "192.168.50.30": 3,   # mensajería
    "192.168.50.10": 2,   # analista
    "192.168.50.1": 2,    # gateway
}

# Severidad textual -> escala 1-5.
SEVERITY = {"baja": 2, "media": 4, "alta": 5}

LEVELS = [(85, "Crítico"), (65, "Alto"), (40, "Medio"), (0, "Bajo")]


@dataclass
class Signal:
    source: str          # fuente de detección, p. ej. "IDS:LAB-07" o "firewall"
    target: str          # activo afectado (IP)
    attacker: str        # origen observado
    severity: str        # baja|media|alta
    detail: str
    window: int = 0      # ventana temporal (para deduplicar/agrupar)

    def key(self) -> tuple:
        # Incluye el detalle para no colapsar reglas distintas de una misma
        # fuente; las fuentes se cuentan aparte (distintos sistemas de detección).
        return (self.source, self.target, self.attacker, self.window, self.detail)


def _level(score: float) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "Bajo"


def score_incident(sev_max: int, criticality: int, sources: int) -> dict[str, Any]:
    a = 40 * (sev_max / 5)
    b = 30 * (criticality / 5)
    c = 30 * min(sources / 3, 1)
    total = round(a + b + c)
    return {
        "score": total, "nivel": _level(total),
        "factores": {"severidad_max": f"{sev_max}/5 -> {a:.0f}",
                     "criticidad_activo": f"{criticality}/5 -> {b:.0f}",
                     "fuentes": f"{sources}/3 -> {c:.0f}"},
    }


def correlate(signals: list[Signal], dedup_window: int = 1) -> dict[str, Any]:
    """Normaliza, deduplica, agrupa por activo y prioriza."""
    # Deduplicación: señales idénticas (misma fuente/activo/atacante/ventana).
    seen: dict[tuple, Signal] = {}
    raw = len(signals)
    for s in signals:
        seen.setdefault(s.key(), s)
    deduped = list(seen.values())

    # Agrupación por activo objetivo.
    by_target: dict[str, list[Signal]] = {}
    for s in deduped:
        by_target.setdefault(s.target, []).append(s)

    incidents = []
    for target, sigs in by_target.items():
        sources = {s.source for s in sigs}
        sev_max = max(SEVERITY.get(s.severity, 2) for s in sigs)
        criticality = ASSET_CRITICALITY.get(target, 2)
        sc = score_incident(sev_max, criticality, len(sources))
        incidents.append({
            "activo": target,
            "atacantes": sorted({s.attacker for s in sigs}),
            "fuentes": sorted(sources),
            "n_fuentes": len(sources),
            "severidad_max": sev_max,
            "criticidad": criticality,
            **sc,
            "eventos": [{"fuente": s.source, "detalle": s.detail} for s in sigs],
            "requiere_revision_humana": True,
        })
    incidents.sort(key=lambda i: i["score"], reverse=True)
    return {
        "eventos_brutos": raw, "tras_deduplicar": len(deduped),
        "incidentes": incidents, "n_incidentes": len(incidents),
    }
