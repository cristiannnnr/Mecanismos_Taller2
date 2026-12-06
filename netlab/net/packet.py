"""Parseo y construcción de tramas Ethernet/IPv4/TCP/UDP/ICMP/DNS.

El parseo produce objetos con los mismos campos que usa ``analizar_pcaps.parse``
(len, dmac, smac, ttl, proto, src, dst, sport, dport, seq, ack, flags, win,
optlen, payload; itype/icode/icmpid/icmpseq para ICMP), de modo que las cifras
coinciden campo a campo con el analizador existente.
"""
from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field

from .checksums import checksum16, l4_checksum

ETH_P_IP = 0x0800
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

# Bits de flags TCP (orden del informe/analizador).
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def flags_str(f: int) -> str:
    """Representación textual de flags TCP, igual que ``analizar_pcaps.flagstr``."""
    names = [(SYN, "SYN"), (RST, "RST"), (FIN, "FIN"), (PSH, "PSH"), (ACK, "ACK")]
    return ", ".join(n for b, n in names if f & b)


def mac_to_str(raw: bytes) -> str:
    return raw.hex(":")


def mac_to_bytes(mac: str) -> bytes:
    return bytes(int(x, 16) for x in mac.split(":"))


# ── Objetos de capa ───────────────────────────────────────────────────────────
@dataclass
class TCPSeg:
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    win: int
    optlen: int
    payload: bytes

    @property
    def flag_names(self) -> str:
        return flags_str(self.flags)


@dataclass
class UDPSeg:
    sport: int
    dport: int
    payload: bytes


@dataclass
class ICMPSeg:
    itype: int
    icode: int
    icmpid: int
    icmpseq: int
    payload: bytes


@dataclass
class IPv4Packet:
    src: str
    dst: str
    ttl: int
    proto: int
    ihl: int
    total_len: int
    l4: TCPSeg | UDPSeg | ICMPSeg | bytes


@dataclass
class EthFrame:
    dmac: str
    smac: str
    ethertype: int
    ip: IPv4Packet | None
    length: int
    raw: bytes = field(repr=False, default=b"")

    # Accesos de conveniencia que reflejan el dict de analizar_pcaps.parse.
    @property
    def proto(self) -> int | None:
        return self.ip.proto if self.ip else None

    @property
    def src(self) -> str | None:
        return self.ip.src if self.ip else None

    @property
    def dst(self) -> str | None:
        return self.ip.dst if self.ip else None


# ── Parseo ────────────────────────────────────────────────────────────────────
def decode(data: bytes) -> EthFrame:
    """Decodifica una trama Ethernet completa en un ``EthFrame``.

    Es tolerante: si un encabezado está truncado, deja ``ip=None`` o payload
    vacío en vez de lanzar, para no caerse con tráfico malformado capturado.
    """
    length = len(data)
    if length < 14:
        return EthFrame("", "", 0, None, length, data)
    dmac = mac_to_str(data[0:6])
    smac = mac_to_str(data[6:12])
    ethertype = struct.unpack("!H", data[12:14])[0]
    ip = None
    if ethertype == ETH_P_IP and length >= 34:
        ip = _decode_ipv4(data, 14)
    return EthFrame(dmac, smac, ethertype, ip, length, data)


def _decode_ipv4(d: bytes, off: int) -> IPv4Packet | None:
    if len(d) < off + 20:
        return None
    ver_ihl = d[off]
    ihl = (ver_ihl & 0x0F) * 4
    ttl = d[off + 8]
    proto = d[off + 9]
    total_len = struct.unpack("!H", d[off + 2:off + 4])[0]
    src = socket.inet_ntoa(d[off + 12:off + 16])
    dst = socket.inet_ntoa(d[off + 16:off + 20])
    t = off + ihl
    ip_end = off + total_len if total_len else len(d)
    l4: TCPSeg | UDPSeg | ICMPSeg | bytes
    if proto == PROTO_TCP and len(d) >= t + 20:
        sport, dport, seq, ack = struct.unpack("!HHII", d[t:t + 12])
        doff = (d[t + 12] >> 4) * 4
        flags = d[t + 13]
        win = struct.unpack("!H", d[t + 14:t + 16])[0]
        optlen = doff - 20
        payload = d[t + doff:ip_end]
        l4 = TCPSeg(sport, dport, seq, ack, flags, win, optlen, payload)
    elif proto == PROTO_UDP and len(d) >= t + 8:
        sport, dport, ul = struct.unpack("!HHH", d[t:t + 6])
        payload = d[t + 8:t + ul] if ul >= 8 else d[t + 8:ip_end]
        l4 = UDPSeg(sport, dport, payload)
    elif proto == PROTO_ICMP and len(d) >= t + 8:
        itype, icode = d[t], d[t + 1]
        icmpid, icmpseq = struct.unpack("!HH", d[t + 4:t + 8])
        payload = d[t + 8:ip_end]
        l4 = ICMPSeg(itype, icode, icmpid, icmpseq, payload)
    else:
        l4 = d[t:ip_end]
    return IPv4Packet(src, dst, ttl, proto, ihl, total_len, l4)


# ── Construcción ──────────────────────────────────────────────────────────────
def _ipv4_header(src: str, dst: str, proto: int, payload_len: int, ttl: int = 64,
                 ident: int = 0, flags_frag: int = 0x4000) -> bytes:
    total = 20 + payload_len
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, ident, flags_frag, ttl, proto, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    chk = checksum16(hdr)
    return hdr[:10] + struct.pack("!H", chk) + hdr[12:]


def build_eth(smac: str, dmac: str, ip_bytes: bytes, ethertype: int = ETH_P_IP) -> bytes:
    return mac_to_bytes(dmac) + mac_to_bytes(smac) + struct.pack("!H", ethertype) + ip_bytes


def build_tcp(src: str, dst: str, sport: int, dport: int, *, seq: int = 0, ack: int = 0,
              flags: int = SYN, win: int = 8192, payload: bytes = b"", ttl: int = 64,
              ident: int = 0) -> bytes:
    """Construye un paquete IPv4+TCP completo (sin Ethernet), con checksums."""
    data_off = 5 << 4  # 20 bytes, sin opciones
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_off, flags, win, 0, 0) + payload
    chk = l4_checksum(src, dst, PROTO_TCP, seg)
    seg = seg[:16] + struct.pack("!H", chk) + seg[18:]
    return _ipv4_header(src, dst, PROTO_TCP, len(seg), ttl=ttl, ident=ident) + seg


def build_udp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"",
              ttl: int = 64, ident: int = 0) -> bytes:
    """Construye un paquete IPv4+UDP completo (sin Ethernet), con checksums."""
    length = 8 + len(payload)
    seg = struct.pack("!HHHH", sport, dport, length, 0) + payload
    chk = l4_checksum(src, dst, PROTO_UDP, seg)
    if chk == 0:
        chk = 0xFFFF
    seg = seg[:6] + struct.pack("!H", chk) + seg[8:]
    return _ipv4_header(src, dst, PROTO_UDP, len(seg), ttl=ttl, ident=ident) + seg


def build_icmp_echo(src: str, dst: str, *, icmp_id: int = 0x1337, seq: int = 0,
                    payload: bytes = b"", ttl: int = 64, echo_reply: bool = False,
                    ident: int = 0) -> bytes:
    """Construye un IPv4+ICMP Echo Request (tipo 8) o Reply (tipo 0)."""
    itype = 0 if echo_reply else 8
    seg = struct.pack("!BBHHH", itype, 0, 0, icmp_id, seq) + payload
    chk = checksum16(seg)
    seg = seg[:2] + struct.pack("!H", chk) + seg[4:]
    return _ipv4_header(src, dst, PROTO_ICMP, len(seg), ttl=ttl, ident=ident) + seg


@dataclass
class DNSQuestion:
    name: str
    qtype: int = 1   # A
    qclass: int = 1  # IN


_DNS_QTYPE = {"A": 1, "NS": 2, "CNAME": 5, "NULL": 10, "MX": 15, "TXT": 16, "AAAA": 28}


def _encode_dns_name(name: str) -> bytes:
    out = bytearray()
    for label in name.rstrip(".").split("."):
        lb = label.encode("ascii")
        if len(lb) > 63:
            raise ValueError(f"Etiqueta DNS demasiado larga: {label!r}")
        out.append(len(lb))
        out.extend(lb)
    out.append(0)
    return bytes(out)


def dns_query_message(qname: str, qtype: str | int = "A", *, txid: int = 0x1234,
                      rd: bool = True) -> bytes:
    """Construye el mensaje DNS (sin IP/UDP) de una consulta con una pregunta."""
    qt = _DNS_QTYPE.get(qtype, qtype) if isinstance(qtype, str) else qtype
    flags = 0x0100 if rd else 0x0000
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    return header + _encode_dns_name(qname) + struct.pack("!HH", qt, 1)


def build_dns_query(src: str, dst: str, sport: int, qname: str, qtype: str | int = "A",
                    *, txid: int = 0x1234, rd: bool = True, ttl: int = 64) -> bytes:
    """Construye un IPv4+UDP+DNS con una pregunta (consulta)."""
    return build_udp(src, dst, sport, 53, dns_query_message(qname, qtype, txid=txid, rd=rd), ttl=ttl)


def parse_dns_question(payload: bytes) -> DNSQuestion | None:
    """Extrae la primera pregunta de un payload DNS (sin seguir punteros)."""
    if len(payload) < 12:
        return None
    i = 12
    labels: list[str] = []
    while i < len(payload) and payload[i]:
        ln = payload[i]
        if ln & 0xC0:  # puntero de compresión; no se sigue en consultas simples
            return None
        labels.append(payload[i + 1:i + 1 + ln].decode("ascii", "replace"))
        i += 1 + ln
    if i + 5 > len(payload):
        return DNSQuestion(".".join(labels))
    qtype = struct.unpack("!H", payload[i + 1:i + 3])[0]
    return DNSQuestion(".".join(labels), qtype)
