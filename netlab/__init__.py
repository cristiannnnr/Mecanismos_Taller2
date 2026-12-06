"""netlab — Laboratorio de evaluación en tiempo real para el Taller 2.

Universidad Distrital FJDC · Ingeniería de Sistemas.

Convierte los diez casos del taller (y la Parte II) en demostraciones que
corren en vivo dentro de un laboratorio aislado de network namespaces, con un
visor propio y tráfico capturable por Wireshark/tshark/tcpdump.

Uso académico y defensivo. Todo el tráfico generado vive exclusivamente dentro
de los namespaces ``lab-*`` sobre la red 192.168.50.0/24; nunca toca el
namespace raíz, las interfaces físicas ni Docker, y no hay ruta a Internet.
"""
from __future__ import annotations

__version__ = "0.1.0"
__all__ = ["__version__"]
