"""Escáner SYN para el Caso 8.

Envía un SYN por puerto a un único destino, en orden ascendente y a tasa
constante (firma de herramienta automática). El servidor responde SYN/ACK en
los puertos abiertos y RST/ACK en los cerrados. Bajo ``guard``: destino dentro
del lab y tope de pps.

Uso: ``python -m netlab.tools.synscan --dst 192.168.50.20 --max-port 1024``
"""
from __future__ import annotations

import argparse
import random
import sys

from ..net import build_tcp
from .sender import RawSender


def scan(src: str, dst: str, max_port: int, extra: list[int], rate: float) -> int:
    ports = list(range(1, max_port + 1)) + [p for p in extra if p > max_port]
    ports = sorted(set(ports))
    duration = max(1.0, len(ports) / rate + 2.0)
    rng = random.Random(8)
    with RawSender(pps=rate, duration_s=duration) as tx:
        for port in ports:
            sport = rng.randint(40000, 60000)
            pkt = build_tcp(src, dst, sport, port, seq=rng.getrandbits(32), flags=0x02, win=1024)
            tx.send(pkt, src, dst)
    return len(ports)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.synscan")
    ap.add_argument("--src", default="192.168.50.100")
    ap.add_argument("--dst", default="192.168.50.20")
    ap.add_argument("--max-port", type=int, default=1024)
    ap.add_argument("--extra", default="3306,8080,8443", help="puertos altos a incluir")
    ap.add_argument("--rate", type=float, default=2000.0)
    args = ap.parse_args(argv)
    extra = [int(x) for x in args.extra.split(",") if x.strip()]
    n = scan(args.src, args.dst, args.max_port, extra, args.rate)
    print(f"[synscan] {n} puertos sondeados en {args.dst} desde {args.src}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
