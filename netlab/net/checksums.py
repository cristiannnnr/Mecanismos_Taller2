"""Checksums de Internet (RFC 1071) para IPv4 y para la capa 4 (TCP/UDP/ICMP)."""
from __future__ import annotations

import socket
import struct


def checksum16(data: bytes) -> int:
    """Suma de comprobación de 16 bits en complemento a uno (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    # Doblar los acarreos.
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_checksum(header_without_checksum: bytes) -> int:
    """Checksum de una cabecera IPv4 (con el campo checksum en 0)."""
    return checksum16(header_without_checksum)


def _pseudo_header(src: str, dst: str, proto: int, l4_len: int) -> bytes:
    return (
        socket.inet_aton(src)
        + socket.inet_aton(dst)
        + struct.pack("!BBH", 0, proto, l4_len)
    )


def l4_checksum(src: str, dst: str, proto: int, l4_bytes: bytes) -> int:
    """Checksum TCP/UDP: pseudo-cabecera IPv4 + segmento de capa 4.

    ``l4_bytes`` debe traer su propio campo checksum en 0.
    """
    return checksum16(_pseudo_header(src, dst, proto, len(l4_bytes)) + l4_bytes)
