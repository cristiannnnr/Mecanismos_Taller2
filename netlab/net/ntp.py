"""Mensajes NTPv3/v4 mínimos para la comprobación segura del Caso 6."""
from __future__ import annotations

import struct
import time

PACKET_SIZE = 48
NTP_PORT = 123
CLIENT_MODE = 3
SERVER_MODE = 4
NTP_EPOCH_OFFSET = 2_208_988_800


def _timestamp(unix_time: float | None = None) -> bytes:
    current = time.time() if unix_time is None else unix_time
    whole_seconds = int(current)
    ntp_seconds = whole_seconds + NTP_EPOCH_OFFSET
    fraction = int((current - whole_seconds) * (1 << 32))
    return struct.pack("!II", ntp_seconds & 0xFFFFFFFF, fraction & 0xFFFFFFFF)


def make_client_request(unix_time: float | None = None) -> bytes:
    """Construye una solicitud de hora NTP estándar de 48 bytes (modo cliente)."""
    packet = bytearray(PACKET_SIZE)
    packet[0] = (4 << 3) | CLIENT_MODE
    packet[40:48] = _timestamp(unix_time)
    return bytes(packet)


def make_server_response(request: bytes, unix_time: float | None = None) -> bytes | None:
    """Responde solo a una solicitud de hora estándar; descarta modos de control."""
    if len(request) != PACKET_SIZE:
        return None
    version = (request[0] >> 3) & 0x07
    mode = request[0] & 0x07
    if version not in (3, 4) or mode != CLIENT_MODE:
        return None

    timestamp = _timestamp(unix_time)
    response = bytearray(PACKET_SIZE)
    response[0] = (version << 3) | SERVER_MODE
    response[1] = 2
    response[2] = 4
    response[3] = 0xEC
    response[12:16] = b"LAB "
    response[16:24] = timestamp
    response[24:32] = request[40:48]
    response[32:40] = timestamp
    response[40:48] = timestamp
    return bytes(response)


def is_server_response(response: bytes, request: bytes) -> bool:
    if len(response) != PACKET_SIZE or len(request) != PACKET_SIZE:
        return False
    version = (request[0] >> 3) & 0x07
    response_version = (response[0] >> 3) & 0x07
    mode = response[0] & 0x07
    return (
        response_version == version
        and mode == SERVER_MODE
        and 1 <= response[1] <= 15
        and response[24:32] == request[40:48]
    )
