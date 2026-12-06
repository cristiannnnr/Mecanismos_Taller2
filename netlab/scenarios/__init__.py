"""netlab.scenarios — marco de escenarios por caso y orquestación.

Un escenario corre en cuatro fases (línea base, evento, mitigación,
verificación). El marco levanta el puerto espejo y el agente de captura, ejecuta
las fases (que lanzan servicios y generadores en los nodos), analiza lo
capturado con los detectores y escribe las evidencias.
"""
from __future__ import annotations

from .base import Phase, Scenario
from .session import Session

__all__ = ["Phase", "Scenario", "Session"]
