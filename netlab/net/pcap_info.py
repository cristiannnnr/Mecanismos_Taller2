"""Subcomando ``netlab pcap`` — inspección de una PCAP con el kit propio.

Muestra tamaño, SHA-256, número de paquetes, duración y un desglose por
protocolo y flags, usando exclusivamente ``netlab.net`` (biblioteca estándar).
"""
from __future__ import annotations

import collections
from pathlib import Path

from .. import config
from . import PcapReader, decode, flags_str, pcap_sha256
from .packet import ICMPSeg, TCPSeg, UDPSeg


def _resolve(path: str) -> Path:
    p = Path(path)
    if p.exists():
        return p
    # Permitir "caso1" como atajo a la PCAP de evidencias.
    if path in config.GOLDEN:
        return config.EVIDENCIAS / config.GOLDEN[path]["pcap"]
    cand = config.EVIDENCIAS / path
    if cand.exists():
        return cand
    raise SystemExit(f"No se encontró la PCAP: {path}")


def summarize(path: Path) -> dict:
    protos: collections.Counter = collections.Counter()
    tcp_flags: collections.Counter = collections.Counter()
    srcs: set[str] = set()
    dsts: set[str] = set()
    first_ts = last_ts = None
    n = 0
    with PcapReader(path) as reader:
        for pkt in reader:
            n += 1
            if first_ts is None:
                first_ts = pkt.ts
            last_ts = pkt.ts
            frame = decode(pkt.data)
            if frame.ip is None:
                protos["non-IP"] += 1
                continue
            l4 = frame.ip.l4
            if isinstance(l4, TCPSeg):
                protos["TCP"] += 1
                tcp_flags[flags_str(l4.flags) or "(none)"] += 1
            elif isinstance(l4, UDPSeg):
                protos["UDP"] += 1
            elif isinstance(l4, ICMPSeg):
                protos["ICMP"] += 1
            else:
                protos[f"IP/{frame.ip.proto}"] += 1
            srcs.add(frame.ip.src)
            dsts.add(frame.ip.dst)
    duration = (last_ts - first_ts) if (first_ts is not None and last_ts is not None) else 0.0
    return {
        "packets": n, "duration": duration, "protos": protos, "tcp_flags": tcp_flags,
        "unique_src": len(srcs), "unique_dst": len(dsts),
        "size": path.stat().st_size, "sha256": pcap_sha256(path),
    }


def main(action: str, path: str) -> int:
    p = _resolve(path)
    if action == "hash":
        print(f"{pcap_sha256(p)}  {p.name}")
        return 0
    s = summarize(p)
    if action == "count":
        print(f"{s['packets']} paquetes")
        return 0
    # info
    print(f"Archivo  : {p}")
    print(f"Tamaño   : {s['size']:,} bytes".replace(",", " "))
    print(f"SHA-256  : {s['sha256']}")
    print(f"Paquetes : {s['packets']}    Duración: {s['duration']:.3f} s")
    print(f"Orígenes : {s['unique_src']} distintos    Destinos: {s['unique_dst']} distintos")
    print("Protocolos:")
    for name, c in s["protos"].most_common():
        print(f"   {name:<8} {c}")
    if s["tcp_flags"]:
        print("Flags TCP:")
        for name, c in s["tcp_flags"].most_common():
            print(f"   [{name}] {c}")
    return 0
