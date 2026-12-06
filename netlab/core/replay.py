"""Reproducción de PCAP por el bus de eventos (fuente ``replay``, sin privilegios).

Convierte una PCAP en una secuencia de ``Event`` con marcas de tiempo relativas
al primer paquete y la emite por el bus a una velocidad configurable (x1..x50).
Sirve para la demo en consola, para alimentar el panel web y como motor de las
pruebas de oro.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Iterator

from .. import config
from ..net import PcapReader, decode
from .events import Event, EventBus, event_from_frame
from .filters import compile_filter


def resolve_target(target: str) -> Path:
    p = Path(target)
    if p.exists():
        return p
    if target in config.GOLDEN:
        return config.EVIDENCIAS / config.GOLDEN[target]["pcap"]
    cand = config.EVIDENCIAS / target
    if cand.exists():
        return cand
    raise SystemExit(f"No se encontró el objetivo de replay: {target}")


def iter_events(target: str, source: str = "replay") -> Iterator[Event]:
    path = resolve_target(target)
    t0 = None
    with PcapReader(path) as reader:
        for pkt in reader:
            if t0 is None:
                t0 = pkt.ts
            frame = decode(pkt.data)
            yield event_from_frame(pkt.index, pkt.ts - t0, frame, source=source)


def collect_events(target: str, limit: int = 0) -> list[Event]:
    out: list[Event] = []
    for ev in iter_events(target):
        out.append(ev)
        if limit and len(out) >= limit:
            break
    return out


async def replay_to_bus(bus: EventBus, events: list[Event], speed: float = 1.0) -> None:
    """Emite eventos por el bus respetando las brechas temporales / velocidad."""
    speed = max(0.0, speed)
    prev = None
    for ev in events:
        if speed > 0 and prev is not None:
            gap = (ev.ts - prev) / speed
            if gap > 0:
                await asyncio.sleep(min(gap, 2.0))  # nunca dormir más de 2 s por brecha
        prev = ev.ts
        await bus.publish(ev)


# ── Demo en consola (vista ANSI) ──────────────────────────────────────────────
_HDR = f"{'No.':>6} {'Tiempo':>9}  {'Origen':<21} {'Destino':<21} {'Pr':<4} {'Long':>5}  Info"


def _row(ev: Event) -> str:
    src = f"{ev.ip_src or ev.eth_src}"
    dst = f"{ev.ip_dst or ev.eth_dst}"
    if ev.sport is not None:
        src = f"{ev.ip_src}:{ev.sport}"
        dst = f"{ev.ip_dst}:{ev.dport}"
    return f"{ev.n:>6} {ev.ts:>9.3f}  {src:<21} {dst:<21} {ev.proto:<4} {ev.length:>5}  {ev.summary}"


def main(target: str, speed: float = 1.0, display_filter: str = "", detect: bool = False,
         limit: int = 0) -> int:
    try:
        flt = compile_filter(display_filter)
    except Exception as exc:  # noqa: BLE001
        print(f"Filtro inválido: {exc}", file=sys.stderr)
        return 2

    events = collect_events(target)
    if limit:
        events = events[:limit]

    path = resolve_target(target)
    print(f"Reproduciendo {path.name} — {len(events)} paquetes, velocidad x{speed:g}")
    if display_filter:
        print(f"Filtro: {display_filter}")
    print("=" * 96)
    print(_HDR)
    print("-" * 96)

    matched = 0
    shown = 0
    MAX_SHOW = 40
    det = None
    if detect:
        from ..detect import detector_for

        det = detector_for(target)

    async def _run() -> None:
        nonlocal matched, shown
        bus = EventBus()

        def on_event(ev: Event) -> None:
            nonlocal matched, shown
            if det is not None:
                det.feed(ev)
            if flt.matches(ev):
                matched += 1
                if shown < MAX_SHOW:
                    print(_row(ev))
                    shown += 1
                elif shown == MAX_SHOW:
                    print("   … (salida truncada; use --limit o un filtro más específico) …")
                    shown += 1

        bus.subscribe(on_event)
        await replay_to_bus(bus, events, speed=speed)

    asyncio.run(_run())

    print("-" * 96)
    print(f"Paquetes que cumplen el filtro: {matched} de {len(events)}")
    if det is not None:
        print()
        print(det.render_report())
    return 0
