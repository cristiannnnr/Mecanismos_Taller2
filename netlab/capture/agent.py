"""Agente de captura AF_PACKET.

Escucha una interfaz (normalmente ``br0`` dentro de ``lab-sw``), decodifica cada
trama a un ``Event`` y la entrega a un callback. El callback recibe los bytes
crudos, la marca de tiempo y el evento, de modo que el llamador puede escribir a
la vez el PCAP continuo y el JSONL que consume el panel. Reporta las pérdidas
del kernel (``PACKET_STATISTICS``).

No baja privilegios (a diferencia de tcpdump), así que funciona dentro de un
user namespace sin ``-Z``.
"""
from __future__ import annotations

import json
import signal
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Callable

from .. import config
from ..core.events import Event, event_from_frame
from ..net import decode
from ..net.pcap import PcapWriter, pcap_sha256

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_STATISTICS = 6
PACKET_OUTGOING = 4   # sll_pkttype de las tramas que el propio host acaba de transmitir

# callback(data_crudo, ts_wall, evento)
PacketHook = Callable[[bytes, float, Event], None]


class CaptureAgent:
    """Captura tramas de una interfaz y las entrega a un hook por paquete."""

    def __init__(self, iface: str, on_packet: PacketHook | None = None, source: str = "capture"):
        self.iface = iface
        self.on_packet = on_packet or (lambda data, ts, ev: None)
        self.source = source
        self.seen = 0
        self.dropped = 0
        self._t0: float | None = None
        self._sock: socket.socket | None = None
        self._stop = False

    def open(self) -> None:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.bind((self.iface, 0))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        s.settimeout(0.5)
        self._sock = s

    def _read_stats(self) -> None:
        if self._sock is None:
            return
        try:
            raw = self._sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, struct.calcsize("II"))
            _packets, drops = struct.unpack("II", raw)
            self.dropped += drops
        except OSError:
            pass

    def stop(self) -> None:
        self._stop = True

    def run(self, duration: float | None = None, max_packets: int | None = None,
            on_tick: Callable[["CaptureAgent"], None] | None = None) -> None:
        """Bucle de captura. ``on_tick`` se llama ~1/s (para volcar estadísticas)."""
        assert self._sock is not None, "llamar a open() primero"
        start = time.monotonic()
        last_tick = start
        while not self._stop:
            if duration is not None and (time.monotonic() - start) >= duration:
                break
            if max_packets is not None and self.seen >= max_packets:
                break
            try:
                data, addr = self._sock.recvfrom(65535)
            except socket.timeout:
                data = None
            except OSError:
                break
            # En 'lo' un socket de paquetes ve cada trama DOS veces: al transmitirla
            # (PACKET_OUTGOING) y al recibirla. Wireshark las mostraría como retransmisiones y
            # ACK duplicados falsos. libpcap/tcpdump descarta las salientes de 'lo'; aquí igual.
            # En el puerto espejo 'span' NO se descartan: ahí todas las tramas llegan como
            # salientes del dispositivo dummy y son la captura legítima.
            if data and self.iface == "lo" and addr[2] == PACKET_OUTGOING:
                data = None
            if data:
                wall = time.time()
                if self._t0 is None:
                    self._t0 = wall
                self.seen += 1
                frame = decode(data)
                ev = event_from_frame(self.seen, wall - self._t0, frame, source=self.source)
                self.on_packet(data, wall, ev)
            now = time.monotonic()
            if now - last_tick >= 1.0:
                self._read_stats()
                if on_tick:
                    on_tick(self)
                last_tick = now
        self._read_stats()
        if on_tick:
            on_tick(self)

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None


def _write_stats(path: Path, agent: "CaptureAgent") -> None:
    path.write_text(json.dumps({"seen": agent.seen, "dropped": agent.dropped}), encoding="utf-8")


def _main(argv: list[str]) -> int:
    import argparse

    ap = argparse.ArgumentParser(prog="netlab.capture.agent")
    ap.add_argument("--iface", default=config.LAB_BRIDGE_IF)
    ap.add_argument("--session", required=True, help="directorio de sesión para JSONL/PCAP")
    ap.add_argument("--duration", type=float, default=None)
    ap.add_argument("--max-packets", type=int, default=None)
    ap.add_argument("--source", default="capture")
    args = ap.parse_args(argv)

    session = Path(args.session)
    session.mkdir(parents=True, exist_ok=True)
    jsonl = open(session / "live.jsonl", "w", encoding="utf-8", buffering=1)
    writer = PcapWriter(session / "capture.pcap", live=True)  # live: visible a Wireshark mientras crece
    writer.__enter__()
    stats_path = session / "capture.stats.json"

    def on_packet(data: bytes, ts: float, ev: Event) -> None:
        jsonl.write(json.dumps(ev.to_json(), ensure_ascii=False) + "\n")
        writer.write(data, ts)

    agent = CaptureAgent(args.iface, on_packet=on_packet, source=args.source)
    agent.open()

    def _sig(*_a):
        agent.stop()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)

    agent.run(duration=args.duration, max_packets=args.max_packets,
              on_tick=lambda a: _write_stats(stats_path, a))

    jsonl.close()
    writer.__exit__(None, None, None)
    agent.close()
    sha = pcap_sha256(session / "capture.pcap")
    (session / "capture.pcap.sha256").write_text(f"{sha}  capture.pcap\n", encoding="utf-8")
    _write_stats(stats_path, agent)
    print(f"[capture] {agent.seen} tramas, {agent.dropped} perdidas, SHA-256 {sha}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
