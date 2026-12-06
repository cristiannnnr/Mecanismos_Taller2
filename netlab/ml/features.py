"""Extractor de características por (host de origen, ventana temporal).

Produce las 7 características de ``caso4_ml/anomaly_detector.py`` a partir de los
eventos reales capturados: ``syn_ratio``, ``dur_seg``, ``bytes_pkt``,
``unique_dsts``, ``fin_ratio``, ``dns_label_len`` e ``icmp_ratio``.
"""
from __future__ import annotations

import collections
from typing import Any

FEATURES = ["syn_ratio", "dur_seg", "bytes_pkt", "unique_dsts",
            "fin_ratio", "dns_label_len", "icmp_ratio"]

SYN, FIN = 0x02, 0x01


def extract_windows(events: list[dict], window_s: float = 1.0) -> list[dict[str, Any]]:
    """Agrupa eventos por ventana temporal y calcula las 7 características.

    Se agrega por ventana (no por IP de origen): con orígenes falsificados el
    agrupamiento por host se fragmentaría en miles de ventanas de un paquete,
    perdiendo la señal. ``unique_dsts`` cuenta pares (ip, puerto) destino, que se
    dispara en un escaneo; el campo ``host`` guarda el emisor dominante.
    """
    buckets: dict[int, list[dict]] = collections.defaultdict(list)
    for e in events:
        if not e.get("ip_src"):
            continue
        win = int(e.get("ts", 0.0) / window_s)
        buckets[win].append(e)

    rows: list[dict[str, Any]] = []
    for win, evs in buckets.items():
        n = len(evs)
        tcp = [e for e in evs if e.get("proto") == "TCP"]
        syn = sum(1 for e in tcp if (e.get("flags") or 0) == SYN)
        fin = sum(1 for e in tcp if (e.get("flags") or 0) & FIN)
        icmp = sum(1 for e in evs if e.get("proto") == "ICMP")
        dsts = {(e.get("ip_dst"), e.get("dport")) for e in evs}
        srcs = collections.Counter(e.get("ip_src") for e in evs)
        lengths = [e.get("length", 0) for e in evs]
        dns_lens = [len((e.get("dns_qname") or "").split(".")[0]) for e in evs if e.get("is_dns")]
        tcp_n = max(len(tcp), 1)
        rows.append({
            "host": srcs.most_common(1)[0][0] if srcs else "?", "window": win, "n": n,
            "syn_ratio": syn / tcp_n if tcp else 0.0,
            "dur_seg": window_s,
            "bytes_pkt": (sum(lengths) / n) if n else 0.0,
            "unique_dsts": float(len(dsts)),
            "fin_ratio": fin / tcp_n if tcp else 0.0,
            "dns_label_len": (sum(dns_lens) / len(dns_lens)) if dns_lens else 0.0,
            "icmp_ratio": icmp / n if n else 0.0,
        })
    rows.sort(key=lambda r: r["window"])
    return rows
