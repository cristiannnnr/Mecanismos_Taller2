"""Esquema de evento, bus asíncrono, grabador JSONL y contadores por ventana.

Un ``Event`` normaliza un paquete observado (desde una PCAP o desde el agente de
captura en vivo) a una estructura plana y serializable que alimenta a la vez a
los detectores, al panel web y al archivo JSONL de evidencia.
"""
from __future__ import annotations

import asyncio
import collections
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from ..net.packet import DNSQuestion, EthFrame, ICMPSeg, TCPSeg, UDPSeg, flags_str, parse_dns_question


@dataclass
class Event:
    """Un paquete observado, normalizado y serializable."""

    n: int
    ts: float                     # segundos relativos al inicio de la sesión
    length: int
    eth_src: str = ""
    eth_dst: str = ""
    proto: str = ""               # TCP/UDP/ICMP/IP/non-IP
    ip_src: str | None = None
    ip_dst: str | None = None
    ttl: int | None = None
    sport: int | None = None
    dport: int | None = None
    # TCP
    flags: int | None = None
    flag_names: str = ""
    seq: int | None = None
    ack: int | None = None
    win: int | None = None
    optlen: int | None = None
    # ICMP
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmp_id: int | None = None
    icmp_seq: int | None = None
    # DNS
    dns_qname: str | None = None
    dns_qtype: int | None = None
    is_dns: bool = False
    payload_len: int = 0
    summary: str = ""
    source: str = "replay"        # replay | capture | parte2

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


_QT = {1: "A", 2: "NS", 5: "CNAME", 10: "NULL", 15: "MX", 16: "TXT", 28: "AAAA"}


def event_from_frame(n: int, ts: float, frame: EthFrame, source: str = "replay") -> Event:
    """Construye un ``Event`` a partir de una trama decodificada."""
    ev = Event(n=n, ts=ts, length=frame.length, eth_src=frame.smac, eth_dst=frame.dmac, source=source)
    ip = frame.ip
    if ip is None:
        ev.proto = "non-IP"
        ev.summary = f"Ethertype 0x{frame.ethertype:04x}"
        return ev
    ev.ip_src, ev.ip_dst, ev.ttl = ip.src, ip.dst, ip.ttl
    l4 = ip.l4
    if isinstance(l4, TCPSeg):
        ev.proto = "TCP"
        ev.sport, ev.dport = l4.sport, l4.dport
        ev.flags, ev.flag_names = l4.flags, flags_str(l4.flags)
        ev.seq, ev.ack, ev.win, ev.optlen = l4.seq, l4.ack, l4.win, l4.optlen
        ev.payload_len = len(l4.payload)
        ev.summary = f"{l4.sport} > {l4.dport} [{ev.flag_names}] Seq={l4.seq} Win={l4.win} Len={ev.payload_len}"
    elif isinstance(l4, UDPSeg):
        ev.proto = "UDP"
        ev.sport, ev.dport = l4.sport, l4.dport
        ev.payload_len = len(l4.payload)
        if l4.sport == 53 or l4.dport == 53:
            q = parse_dns_question(l4.payload)
            if q is not None:
                ev.is_dns = True
                ev.dns_qname, ev.dns_qtype = q.name, q.qtype
                ev.summary = f"DNS {_QT.get(q.qtype, q.qtype)} {q.name}"
        if not ev.summary:
            ev.summary = f"{l4.sport} > {l4.dport} Len={ev.payload_len}"
    elif isinstance(l4, ICMPSeg):
        ev.proto = "ICMP"
        ev.icmp_type, ev.icmp_code = l4.itype, l4.icode
        ev.icmp_id, ev.icmp_seq = l4.icmpid, l4.icmpseq
        ev.payload_len = len(l4.payload)
        kind = {8: "Echo request", 0: "Echo reply", 3: "Dest unreachable", 11: "Time exceeded"}.get(l4.itype, f"type {l4.itype}")
        ev.summary = f"ICMP {kind} id={l4.icmpid:#x} seq={l4.icmpseq} len={ev.payload_len}"
    else:
        ev.proto = f"IP/{ip.proto}"
        ev.summary = f"IPv4 proto {ip.proto}"
    return ev


# ── Bus de eventos ────────────────────────────────────────────────────────────
Subscriber = Callable[[Event], Any]
AsyncSubscriber = Callable[[Event], Awaitable[Any]]


class EventBus:
    """Distribuye eventos a suscriptores síncronos y asíncronos.

    Pensado para asyncio: ``publish`` es una corrutina. Los suscriptores
    síncronos se llaman en línea; los asíncronos se esperan en orden. Los
    errores de un suscriptor no detienen a los demás.
    """

    def __init__(self) -> None:
        self._subs: list[Subscriber] = []
        self._asubs: list[AsyncSubscriber] = []
        self.count = 0

    def subscribe(self, fn: Subscriber) -> None:
        self._subs.append(fn)

    def subscribe_async(self, fn: AsyncSubscriber) -> None:
        self._asubs.append(fn)

    async def publish(self, ev: Event) -> None:
        self.count += 1
        for fn in self._subs:
            try:
                fn(ev)
            except Exception:  # noqa: BLE001 — un suscriptor no tumba al bus
                pass
        for fn in self._asubs:
            try:
                await fn(ev)
            except Exception:  # noqa: BLE001
                pass


class JsonlRecorder:
    """Graba eventos como JSON Lines (uno por línea)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "w", encoding="utf-8")
        self.n = 0

    def __call__(self, ev: Event) -> None:
        self._fh.write(json.dumps(ev.to_json(), ensure_ascii=False) + "\n")
        self.n += 1

    def close(self) -> None:
        self._fh.flush()
        self._fh.close()

    def __enter__(self) -> "JsonlRecorder":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# ── Contadores por ventana ────────────────────────────────────────────────────
class WindowCounters:
    """Cuenta eventos por ventanas de 1 s y 5 s, por categoría.

    Las categorías las define una función clasificadora (p. ej. protocolo o
    tipo de flag), de modo que cada caso puede medir lo que le interesa.
    """

    def __init__(self, classify: Callable[[Event], str] | None = None):
        self.classify = classify or (lambda ev: ev.proto)
        self.per_second: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
        self.total: collections.Counter = collections.Counter()

    def __call__(self, ev: Event) -> None:
        cat = self.classify(ev)
        sec = int(ev.ts)
        self.per_second[sec][cat] += 1
        self.total[cat] += 1

    def window(self, sec: int, width: int = 1) -> collections.Counter:
        agg: collections.Counter = collections.Counter()
        for s in range(sec, sec + width):
            agg.update(self.per_second.get(s, {}))
        return agg

    def rate_per_min(self, cat: str, duration_s: float) -> float:
        if duration_s <= 0:
            return 0.0
        return self.total.get(cat, 0) / duration_s * 60.0
