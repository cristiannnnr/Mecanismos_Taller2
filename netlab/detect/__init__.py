"""netlab.detect — detectores de los casos sobre el flujo de eventos.

Cada detector implementa una regla del informe (LAB-01..LAB-08), acumula estado
al recibir eventos y produce métricas, alertas y una ficha de hallazgo con el
formato de la sección 7 de la guía.
"""
from __future__ import annotations

from .base import Alert, Detector, Finding, shannon_entropy
from .cases import (
    Caso1SynFlood,
    Caso2DnsTunnel,
    Caso5TcpReset,
    Caso6UdpReflex,
    Caso7Icmp,
    Caso8PortScan,
)

_REGISTRY: dict[str, type[Detector]] = {
    "caso1": Caso1SynFlood,
    "caso2": Caso2DnsTunnel,
    "caso5": Caso5TcpReset,
    "caso6": Caso6UdpReflex,
    "caso7": Caso7Icmp,
    "caso8": Caso8PortScan,
}


def detector_for(target: str) -> Detector:
    """Devuelve una instancia del detector asociado a un caso (p. ej. 'caso1')."""
    key = target
    for k in _REGISTRY:
        if target == k or target.startswith(k):
            key = k
            break
    if key not in _REGISTRY:
        raise KeyError(f"No hay detector para {target!r}. Opciones: {', '.join(_REGISTRY)}")
    return _REGISTRY[key]()


def available() -> list[str]:
    return list(_REGISTRY)


__all__ = [
    "Alert", "Detector", "Finding", "shannon_entropy",
    "Caso1SynFlood", "Caso2DnsTunnel", "Caso5TcpReset", "Caso6UdpReflex",
    "Caso7Icmp", "Caso8PortScan", "detector_for", "available",
]
