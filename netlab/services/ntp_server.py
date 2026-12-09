"""Servidor NTP de demostración, acotado al laboratorio y sin amplificación."""
from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
import time

from .. import config, guard
from ..net.ntp import NTP_PORT, make_server_response

MAX_REQUESTS = 80


def serve(bind_ip: str, duration: float, max_requests: int = MAX_REQUESTS) -> int:
    guard.require_lab_namespace("servidor NTP de demostración")
    guard.check_destination(bind_ip)
    guard.check_duration(duration)
    if not 1 <= max_requests <= MAX_REQUESTS:
        raise ValueError(f"max_requests debe estar entre 1 y {MAX_REQUESTS}")

    allowed_network = config.LAB_SUBNET
    start = time.monotonic()
    replied = dropped = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((bind_ip, NTP_PORT))
        server.settimeout(0.5)
        print(f"[ntp] demo en {bind_ip}:{NTP_PORT}; max_requests={max_requests}", flush=True)
        while time.monotonic() - start < duration and replied < max_requests:
            try:
                request, peer = server.recvfrom(512)
            except socket.timeout:
                continue
            if ipaddress.IPv4Address(peer[0]) not in allowed_network:
                dropped += 1
                continue
            response = make_server_response(request)
            if response is None:
                dropped += 1
                continue
            guard.check_flow(bind_ip, peer[0])
            server.sendto(response, peer)
            replied += 1

    print(f"[ntp] respuestas={replied} descartadas={dropped}", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netlab.services.ntp_server")
    parser.add_argument("--bind", default="192.168.50.53")
    parser.add_argument("--duration", type=float, default=45.0)
    parser.add_argument("--max-requests", type=int, default=MAX_REQUESTS)
    args = parser.parse_args(argv)
    return serve(args.bind, args.duration, args.max_requests)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
