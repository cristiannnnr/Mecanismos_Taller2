"""Generador ICMP para el Caso 7.

Modos:

* ``flood``: Echo Request de tamaño fijo (1472 B por defecto) cuyo payload es un
  único byte repetido = ``seq % 256`` (entropía 0 por paquete; patrón del PCAP
  del informe). Demuestra inundación/prueba de carga unidireccional.
* ``tunnel``: payload de alta entropía y tamaño variable, para contrastar la
  firma de un verdadero túnel ICMP.

El servidor destino responde con Echo Reply (lo hace el kernel), así que a
diferencia del PCAP original aquí sí hay respuestas reales.
"""
from __future__ import annotations

import argparse
import os
import sys

from ..net import build_icmp_echo
from .sender import RawSender


def generate(src: str, dst: str, rate: float, count: int, size: int = 1472,
             mode: str = "flood", icmp_id: int = 0x1337) -> int:
    rng = __import__("random").Random(7)
    duration = max(1.0, count / rate + 1.0)
    sent = 0
    with RawSender(pps=rate, duration_s=duration) as tx:
        for seq in range(count):
            if mode == "tunnel":
                payload = bytes(rng.getrandbits(8) for _ in range(rng.randint(400, size)))
            else:  # flood: un byte repetido = seq % 256
                payload = bytes([seq % 256]) * size
            pkt = build_icmp_echo(src, dst, icmp_id=icmp_id, seq=seq, payload=payload)
            tx.send(pkt, src, dst)
            sent += 1
    return sent


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.icmp_gen")
    ap.add_argument("--src", default="192.168.50.100")
    ap.add_argument("--dst", default="192.168.50.20")
    ap.add_argument("--rate", type=float, default=7.5, help="Echo Request por segundo")
    ap.add_argument("--count", type=int, default=30)
    ap.add_argument("--size", type=int, default=1472, help="bytes de payload")
    ap.add_argument("--mode", choices=["flood", "tunnel"], default="flood")
    ap.add_argument("--id", type=lambda x: int(x, 0), default=0x1337)
    args = ap.parse_args(argv)
    sent = generate(args.src, args.dst, args.rate, args.count, args.size, args.mode, args.id)
    print(f"[icmp_gen] enviados {sent} Echo Request ({args.mode}) {args.src} -> {args.dst}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
