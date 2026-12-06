"""netlab.tools — generadores de tráfico e inspectores, todos bajo ``guard``.

Cada generador construye paquetes con ``netlab.net`` y los envía con un socket
IP crudo, respetando los topes de tasa/duración/presupuesto del guard. Están
pensados para ejecutarse dentro de un nodo del laboratorio
(``ip netns exec lab-...``), nunca en el namespace raíz.
"""
from __future__ import annotations

from .sender import RawSender

__all__ = ["RawSender"]
