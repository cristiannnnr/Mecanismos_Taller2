"""Cliente TCP que abre sesiones y las deja inactivas (Caso 5).

Establece N conexiones reales (handshake completo del kernel) a un servidor y
las mantiene abiertas sin enviar datos, para que un dispositivo intermedio
(el gateway simulado) las corte por inactividad.
"""
from __future__ import annotations

import argparse
import socket
import sys
import time


def run(dst: str, port: int, sessions: int, hold: float) -> int:
    socks = []
    for _ in range(sessions):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        try:
            s.connect((dst, port))
            socks.append(s)
        except OSError as exc:
            sys.stderr.write(f"[idle-client] no conectó: {exc}\n")
    print(f"[idle-client] {len(socks)} sesiones establecidas a {dst}:{port}, inactivas {hold:.0f}s",
          flush=True)
    time.sleep(hold)
    for s in socks:
        try:
            s.close()
        except OSError:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.tcp_idle_client")
    ap.add_argument("--dst", default="192.168.50.20")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--sessions", type=int, default=6)
    ap.add_argument("--hold", type=float, default=8.0)
    args = ap.parse_args(argv)
    return run(args.dst, args.port, args.sessions, args.hold)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
