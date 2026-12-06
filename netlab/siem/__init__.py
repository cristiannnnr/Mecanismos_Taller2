"""netlab.siem — correlación y priorización de alertas (Caso 9).

Pipeline explicable: normalización → deduplicación → enriquecimiento →
agrupación por host/ventana → score → cola de revisión humana. El score sigue
la fórmula del informe y guarda sus factores. Ningún bloqueo automático.
"""
from __future__ import annotations

from .pipeline import Signal, correlate, score_incident

__all__ = ["Signal", "correlate", "score_incident"]
