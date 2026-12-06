"""Puente a herramientas externas: tcpdump, tshark y Wireshark.

Sobre el puerto espejo ``span`` (o cualquier interfaz) del namespace del switch:

* ``tcpdump``: vista de texto en vivo. Usa ``-Z root`` porque, dentro de un user
  namespace, tcpdump no puede bajar privilegios al usuario ``tcpdump``.
* ``tshark``: cruce de conteos (si está instalado).
* ``wireshark``: lee una FIFO alimentada por ``tcpdump -w -`` para ver el tráfico
  del lab en vivo en la GUI, sin ejecutar Wireshark como root.

Instalar tshark/wireshark requiere aprobación del usuario; si no están, se usa
tcpdump (siempre presente) y el PCAP/FIFO.
"""
from __future__ import annotations

import shutil

from .. import config
from .mirror import SPAN_IF


def _which(binary: str) -> str | None:
    return shutil.which(binary) or shutil.which(binary, path="/usr/sbin:/sbin:/usr/bin:/bin")


def tcpdump_argv(iface: str = SPAN_IF, netns: str | None = None, display_filter: str = "",
                 count: int | None = None) -> list[str]:
    """Comando tcpdump para ver el tráfico en vivo (texto)."""
    ns = ["ip", "netns", "exec", netns or config.LAB_BRIDGE]
    cmd = ns + ["tcpdump", "-Z", "root", "-lni", iface]
    if count:
        cmd += ["-c", str(count)]
    if display_filter:
        cmd += [display_filter]
    return cmd


def tshark_argv(iface: str = SPAN_IF, netns: str | None = None, display_filter: str = "") -> list[str] | None:
    if not _which("tshark"):
        return None
    ns = ["ip", "netns", "exec", netns or config.LAB_BRIDGE]
    cmd = ns + ["tshark", "-ni", iface]
    if display_filter:
        cmd += ["-Y", display_filter]
    return cmd


def wireshark_fifo_argv(fifo_path: str, iface: str = SPAN_IF, netns: str | None = None) -> dict:
    """Devuelve los dos comandos para el puente de FIFO hacia Wireshark.

    ``feeder`` escribe el PCAP en vivo a la FIFO; ``viewer`` es el comando que
    el usuario corre (en el namespace raíz, con su GUI) para leerla.
    """
    ns = ["ip", "netns", "exec", netns or config.LAB_BRIDGE]
    feeder = ns + ["tcpdump", "-Z", "root", "-U", "-ni", iface, "-w", fifo_path]
    viewer = ["wireshark", "-k", "-i", fifo_path] if _which("wireshark") else None
    return {"feeder": feeder, "viewer": viewer, "fifo": fifo_path}


def external_tools_status() -> dict[str, bool]:
    return {
        "tcpdump": _which("tcpdump") is not None,
        "tshark": _which("tshark") is not None,
        "wireshark": _which("wireshark") is not None,
    }
