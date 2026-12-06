"""Emisor de paquetes IP crudos con control de seguridad (guard).

Usa ``AF_INET/SOCK_RAW`` con ``IP_HDRINCL``: el proceso construye la cabecera IP
completa (incluida la dirección de origen, que puede ser del rango de
falsificación interno 10.0.0.0/16) y el kernel resuelve el MAC del siguiente
salto por ARP dentro del lab. Cada envío pasa por ``guard`` (origen/destino
válidos, tasa y presupuesto) y respeta la cadencia objetivo.
"""
from __future__ import annotations

import socket
import time

from .. import guard


class RawSender:
    """Envía paquetes IPv4 ya construidos, con pacing y límites del guard."""

    def __init__(self, pps: float, duration_s: float, require_lab: bool = True):
        if require_lab:
            guard.require_lab_namespace("RawSender")
        self.budget = guard.Budget(pps=pps, duration_s=duration_s)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        self._sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        self._next_send = time.monotonic()

    def send(self, ip_packet: bytes, src: str, dst: str) -> None:
        guard.check_flow(src, dst)
        # pacing: respetar el intervalo objetivo sin acumular deriva
        now = time.monotonic()
        if now < self._next_send:
            time.sleep(self._next_send - now)
        self._sock.sendto(ip_packet, (dst, 0))
        self.budget.account(len(ip_packet))
        self._next_send += self.budget.interval

    @property
    def sent(self) -> int:
        return self.budget.sent_packets

    @property
    def sent_bytes(self) -> int:
        return self.budget.sent_bytes

    def close(self) -> None:
        self._sock.close()

    def __enter__(self) -> "RawSender":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
