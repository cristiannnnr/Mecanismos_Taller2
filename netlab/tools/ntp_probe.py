"""Sonda de hora NTP estándar con límites estrictos para el Caso 6."""
from __future__ import annotations

import argparse
import socket
import sys
import time

from .. import guard
from ..net.ntp import NTP_PORT, is_server_response, make_client_request

MAX_COUNT = 60
MAX_RATE = 20.0
SOCKET_TIMEOUT = 1.0


def probe(dst: str, count: int = 5, rate: float = 2.0, source_port: int = 0,
          allow_loss: bool = False) -> tuple[int, int]:
    guard.require_lab_namespace("sonda NTP")
    guard.check_destination(dst)
    guard.check_rate(rate)
    if not 1 <= count <= MAX_COUNT:
        raise ValueError(f"count debe estar entre 1 y {MAX_COUNT}")
    if rate > MAX_RATE:
        raise ValueError(f"rate no puede superar {MAX_RATE:g} solicitudes/s")
    if source_port and not 49152 <= source_port <= 65535:
        raise ValueError("source_port debe ser 0 o estar entre 49152 y 65535")

    response_count = request_bytes = response_bytes = 0
    interval = 1.0 / rate
    next_send = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("0.0.0.0", source_port))
        for _ in range(count):
            delay = next_send - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            request = make_client_request()
            client.sendto(request, (dst, NTP_PORT))
            request_bytes += len(request)
            client.settimeout(min(SOCKET_TIMEOUT, interval))
            try:
                response, peer = client.recvfrom(512)
            except socket.timeout:
                if not allow_loss:
                    raise RuntimeError(f"sin respuesta NTP de {dst}:{NTP_PORT}")
                next_send += interval
                continue
            if peer != (dst, NTP_PORT) or not is_server_response(response, request):
                raise RuntimeError(f"respuesta NTP inválida desde {peer[0]}:{peer[1]}")
            response_count += 1
            response_bytes += len(response)
            next_send += interval

    print(
        f"[ntp_probe] solicitudes={count} respuestas={response_count} "
        f"bytes={request_bytes}/{response_bytes} "
        f"factor={response_bytes / request_bytes:.2f}x",
        flush=True,
    )
    return count, response_count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netlab.tools.ntp_probe")
    parser.add_argument("--dst", default="192.168.50.53")
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--rate", type=float, default=2.0)
    parser.add_argument("--source-port", type=int, default=0)
    parser.add_argument("--allow-loss", action="store_true",
                        help="continúa con solicitudes sin respuesta durante la fase limitada")
    args = parser.parse_args(argv)
    probe(args.dst, args.count, args.rate, args.source_port, args.allow_loss)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
