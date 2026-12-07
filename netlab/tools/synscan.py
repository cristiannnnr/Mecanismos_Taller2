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


def scan(src: str, dst: str, max_port: int, extra: list[int], rate: float,
         win: int = 1024, seed: int = 8) -> int:
    """Un SYN por puerto, en orden ascendente.

    ``win`` es la ventana TCP de los SYN: sirve de marcador de fase en Wireshark
    (``tcp.window_size_value == 2048`` aísla el re-escaneo de verificación).
    ``seed`` fija los puertos de origen/ISN; dos escaneos con la misma semilla reutilizarían
    las mismas 4-tuplas, algo que Wireshark marcaría como «port numbers reused».
    """
    ports = list(range(1, max_port + 1)) + [p for p in extra if p > max_port]
    ports = sorted(set(ports))
    duration = max(1.0, len(ports) / rate + 2.0)
    rng = random.Random(seed)
    with RawSender(pps=rate, duration_s=duration) as tx:
        for port in ports:
            sport = rng.randint(40000, 60000)
            pkt = build_tcp(src, dst, sport, port, seq=rng.getrandbits(32), flags=0x02, win=win)
            tx.send(pkt, src, dst)
    return len(ports)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.synscan")
    ap.add_argument("--src", default="192.168.50.100")
    ap.add_argument("--dst", default="192.168.50.20")
    ap.add_argument("--max-port", type=int, default=1024)
    ap.add_argument("--extra", default="3306,8080,8443", help="puertos altos a incluir")
    ap.add_argument("--rate", type=float, default=2000.0)
    ap.add_argument("--win", type=int, default=1024, help="ventana TCP de los SYN (marcador de fase)")
    ap.add_argument("--seed", type=int, default=8, help="semilla de puertos de origen/ISN")
    args = ap.parse_args(argv)
    extra = [int(x) for x in args.extra.split(",") if x.strip()]
    n = scan(args.src, args.dst, args.max_port, extra, args.rate, win=args.win, seed=args.seed)
    print(f"[synscan] {n} puertos sondeados en {args.dst} desde {args.src}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
