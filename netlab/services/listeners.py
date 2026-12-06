"""Listeners TCP/UDP de laboratorio.

* ``banner``: acepta conexiones TCP y envía un banner (para inventario/escaneo).
* ``silent``: solo escucha (para que el kernel responda SYN/ACK a un escaneo o
  acumule la cola SYN bajo una inundación), sin aceptar.

Uso: ``python -m netlab.services.listeners --ports 21:ftp,80:http --mode banner``
"""
from __future__ import annotations

import argparse
import signal
import socket
import sys
import threading
import time

# Banners de servicios heredados (coinciden con la tabla del informe, Caso 3).
BANNERS = {
    21: b"220 (vsFTPd 2.3.4)\r\n",
    22: b"SSH-2.0-OpenSSH_9.6\r\n",
    23: b"\xff\xfd\x18Ubuntu 24.04 LTS\r\nlogin: ",
    25: b"220 lab.internal ESMTP Postfix\r\n",
    80: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\nContent-Length: 2\r\n\r\nok",
    110: b"+OK POP3 ready\r\n",
    143: b"* OK IMAP4rev1 ready\r\n",
    443: b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n\r\n",
    445: b"SMB 4.17\r\n",
    3306: b"\x4a\x00\x00\x00\x0a8.0.32-lab\x00",
    8080: b"HTTP/1.1 200 OK\r\nServer: Apache-Coyote/1.1 (Tomcat 9.0.70)\r\n\r\nConsole",
    8443: b"HTTP/1.1 200 OK\r\nServer: Tomcat 9.0.70\r\n\r\n",
}


def _parse_ports(spec: str) -> list[int]:
    ports = []
    for item in spec.split(","):
        item = item.strip()
        if not item:
            continue
        ports.append(int(item.split(":")[0]))
    return ports


def _serve_tcp(host: str, port: int, mode: str, backlog: int, stop: threading.Event) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((host, port))
        s.listen(backlog)
    except OSError as exc:
        sys.stderr.write(f"[listener] no se pudo escuchar en {port}: {exc}\n")
        return
    s.settimeout(0.5)
    if mode == "silent":
        # Solo mantener el socket en escucha; no aceptar (cola SYN / SYN-ACK).
        while not stop.is_set():
            time.sleep(0.2)
        s.close()
        return
    if mode == "hold":
        # Aceptar y mantener las conexiones abiertas e inactivas (Caso 5).
        held = []
        while not stop.is_set():
            try:
                conn, _addr = s.accept()
                held.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break
        for c in held:
            try:
                c.close()
            except OSError:
                pass
        s.close()
        return
    while not stop.is_set():
        try:
            conn, _addr = s.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            conn.sendall(BANNERS.get(port, b"lab-service\r\n"))
            conn.settimeout(0.3)
            try:
                conn.recv(256)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            conn.close()
    s.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.services.listeners")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--ports", required=True, help="p. ej. 21,22,80,443 o 80:http,21:ftp")
    ap.add_argument("--mode", choices=["banner", "silent", "hold"], default="banner")
    ap.add_argument("--backlog", type=int, default=16)
    ap.add_argument("--duration", type=float, default=60.0)
    args = ap.parse_args(argv)

    ports = _parse_ports(args.ports)
    stop = threading.Event()
    threads = [threading.Thread(target=_serve_tcp, args=(args.host, p, args.mode, args.backlog, stop),
                                daemon=True) for p in ports]
    for t in threads:
        t.start()

    def _sig(*_a):
        stop.set()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    print(f"[listener] {args.mode} en puertos {ports} (backlog={args.backlog})", flush=True)
    start = time.monotonic()
    while not stop.is_set() and (time.monotonic() - start) < args.duration:
        time.sleep(0.2)
    stop.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
