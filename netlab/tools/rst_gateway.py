"""Gateway simulado que corta sesiones TCP inactivas con un RST (Caso 5).

Dos roles que cooperan por un archivo de sesiones compartido:

* ``--role sniff`` (en ``lab-sw``): escucha el puerto espejo y aprende cada
  sesión (ISN del servidor desde el SYN/ACK, MAC del cliente desde el SYN),
  volcándolas a un JSON.
* ``--role inject`` (en ``lab-gw``): lee ese JSON y, tras la inactividad, emite
  un RST *desde su propia interfaz* (por eso ingresa al puente y queda
  capturado). Forja la IP del servidor en capa 3 (para que el cliente acepte el
  RST y cierre sin FIN) con su propio MAC de gateway en capa 2.

La variante ``inject`` usa secuencia fuera de ventana para contrastar la firma
de una inyección contra una sesión activa frente a un timeout.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from pathlib import Path

from .. import config
from ..net import build_eth, build_tcp, decode
from ..net.packet import TCPSeg

ETH_P_ALL = 0x0003
SYN_ACK = 0x12
ACK = 0x10
RST = 0x04


def _open_pkt(iface: str, rx: bool) -> socket.socket:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.bind((iface, 0))
    if rx:
        s.settimeout(0.5)
    return s


def run_sniff(server_ip: str, server_port: int, duration: float, session_file: Path) -> int:
    rx = _open_pkt("span", rx=True)
    sessions: dict[str, dict] = {}
    start = time.monotonic()
    while time.monotonic() - start < duration:
        try:
            data = rx.recv(2048)
        except socket.timeout:
            continue
        frame = decode(data)
        l4 = frame.ip.l4 if frame.ip else None
        if not isinstance(l4, TCPSeg):
            continue
        if l4.flags == SYN_ACK and frame.ip.src == server_ip and l4.sport == server_port:
            key = f"{frame.ip.dst}:{l4.dport}"
            sessions.setdefault(key, {})
            sessions[key].update(server_isn=l4.seq, client_mac=frame.dmac,
                                 client_ip=frame.ip.dst, client_port=l4.dport, established=False)
            session_file.write_text(json.dumps(sessions), encoding="utf-8")
        elif l4.flags & ACK and frame.ip.dst == server_ip and l4.dport == server_port:
            key = f"{frame.ip.src}:{l4.sport}"
            if key in sessions and not sessions[key].get("established"):
                sessions[key]["established"] = True
                session_file.write_text(json.dumps(sessions), encoding="utf-8")
    rx.close()
    print(f"[rst-gateway/sniff] sesiones aprendidas: {len(sessions)}", flush=True)
    return 0


def run_inject(server_ip: str, server_port: int, idle: float, duration: float,
               session_file: Path, mode: str) -> int:
    gw = config.NODES["gw"]
    tx = _open_pkt(gw.veth_ns, rx=False)  # gw0: la propia interfaz del gateway
    seen: dict[str, float] = {}
    done: set[str] = set()
    sent = 0
    start = time.monotonic()
    while time.monotonic() - start < duration:
        now = time.monotonic()
        try:
            sessions = json.loads(session_file.read_text(encoding="utf-8")) if session_file.exists() else {}
        except (OSError, json.JSONDecodeError):
            sessions = {}
        for key, s in sessions.items():
            if not s.get("established"):
                continue
            seen.setdefault(key, now)
            if key not in done and now - seen[key] >= idle:
                _send_rst(s, server_ip, server_port, gw, tx, mode)
                done.add(key)
                sent += 1
        time.sleep(0.2)
    tx.close()
    print(f"[rst-gateway/inject] RST emitidos ({mode}): {sent}", flush=True)
    return 0


def _send_rst(s: dict, server_ip: str, server_port: int, gw, tx, mode: str) -> None:
    seq = (s["server_isn"] + 1) & 0xFFFFFFFF
    if mode == "inject":
        seq = (s["server_isn"] + 50000) & 0xFFFFFFFF  # fuera de ventana
    ip = build_tcp(server_ip, s["client_ip"], server_port, int(s["client_port"]),
                   seq=seq, flags=RST, win=0)
    frame = build_eth(gw.mac, s["client_mac"], ip)
    tx.send(frame)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.rst_gateway")
    ap.add_argument("--role", choices=["sniff", "inject"], required=True)
    ap.add_argument("--server", default="192.168.50.20")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--idle", type=float, default=3.0)
    ap.add_argument("--duration", type=float, default=20.0)
    ap.add_argument("--session-file", required=True)
    ap.add_argument("--mode", choices=["timeout", "inject"], default="timeout")
    args = ap.parse_args(argv)
    sf = Path(args.session_file)
    if args.role == "sniff":
        return run_sniff(args.server, args.port, args.duration, sf)
    return run_inject(args.server, args.port, args.idle, args.duration, sf, args.mode)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
