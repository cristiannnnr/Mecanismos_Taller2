"""netlab.capture — captura en vivo (AF_PACKET), muestreador de componentes y
puente a herramientas externas (tcpdump/tshark/Wireshark).

La captura corre dentro del namespace del switch (``lab-sw``), donde está el
puente ``br0``; sobre un puente, ``br0`` ve el tráfico conmutado entre nodos.
"""
from __future__ import annotations

from .agent import CaptureAgent

__all__ = ["CaptureAgent"]
