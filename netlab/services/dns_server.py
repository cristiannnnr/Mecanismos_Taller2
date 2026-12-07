"""Servidor DNS de laboratorio (UDP) para los Casos 2 y 6.

Responde consultas A/AAAA/TXT para las zonas de prueba. Opcionalmente aplica un
límite de respuestas por segundo (RRL) para la fase de mitigación. En el Caso 6
puede amplificar la respuesta (payload grande) para ilustrar la reflexión.

No es un resolver recursivo ni autoritativo público: responde solo nombres de
prueba dentro del lab.
"""
from __future__ import annotations

import argparse
import socket
import struct
import sys
import time

TYPE_A, TYPE_TXT, TYPE_AAAA = 1, 16, 28


def _parse_question(packet: bytes):
    if len(packet) < 12:
        return None
    txid = struct.unpack_from("!H", packet, 0)[0]
    off = 12
    labels = []
    while off < len(packet) and packet[off]:
        ln = packet[off]
        if ln & 0xC0:
            return None
        labels.append(packet[off + 1:off + 1 + ln])
        off += 1 + ln
    off += 1
    if off + 4 > len(packet):
        return None
    qtype, _qclass = struct.unpack_from("!HH", packet, off)
    question = packet[12:off + 4]
    return txid, b".".join(labels).decode("ascii", "replace"), qtype, question


def _response(txid: int, question: bytes, qtype: int, amplify: int) -> bytes:
    # cabecera: QR=1, AA=1, 1 pregunta, N respuestas
    answers = b""
    count = 0
    if qtype == TYPE_A:
        answers = b"\xc0\x0c" + struct.pack("!HHIH", TYPE_A, 1, 30, 4) + socket.inet_aton("192.0.2.10")
        count = 1
    elif qtype == TYPE_TXT:
        txt = b"lab-demo-record"
        rdata = bytes([len(txt)]) + txt
        answers = b"\xc0\x0c" + struct.pack("!HHIH", TYPE_TXT, 1, 30, len(rdata)) + rdata
        count = 1
    # amplificación opcional (Caso 6): rellenar con registros TXT adicionales VÁLIDOS.
    # En un TXT, cada <character-string> lleva su longitud en el primer byte (máx. 255) y debe
    # coincidir con los bytes que siguen; si no, Wireshark marca «Malformed Packet».
    for _ in range(max(0, amplify)):
        pad = b"A" * 200
        rdata = bytes([len(pad)]) + pad
        answers += b"\xc0\x0c" + struct.pack("!HHIH", TYPE_TXT, 1, 30, len(rdata)) + rdata
        count += 1
    header = struct.pack("!HHHHHH", txid, 0x8400, 1, count, 0, 0)
    return header + question + answers


def run(bind_ip: str, port: int, duration: float, rate_limit: int, amplify: int) -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind_ip, port))
    s.settimeout(0.5)
    print(f"[dns] escuchando en {bind_ip}:{port} rate_limit={rate_limit}/s amplify={amplify}", flush=True)
    start = time.monotonic()
    window = int(start)
    in_window = 0
    answered = dropped = 0
    while time.monotonic() - start < duration:
        try:
            data, addr = s.recvfrom(2048)
        except socket.timeout:
            continue
        now = int(time.monotonic())
        if now != window:
            window = now
            in_window = 0
        parsed = _parse_question(data)
        if not parsed:
            continue
        txid, _name, qtype, question = parsed
        if rate_limit and in_window >= rate_limit:
            dropped += 1
            continue
        in_window += 1
        s.sendto(_response(txid, question, qtype, amplify), addr)
        answered += 1
    s.close()
    print(f"[dns] respondidas={answered} descartadas(RRL)={dropped}", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.services.dns_server")
    ap.add_argument("--bind", default="192.168.50.53")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--duration", type=float, default=60.0)
    ap.add_argument("--rate-limit", type=int, default=0, help="respuestas/s (0 = sin límite)")
    ap.add_argument("--amplify", type=int, default=0, help="registros TXT extra (reflexión, Caso 6)")
    args = ap.parse_args(argv)
    return run(args.bind, args.port, args.duration, args.rate_limit, args.amplify)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
