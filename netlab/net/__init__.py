"""netlab.net — kit de paquetes con la biblioteca estándar.

Lee y construye tramas Ethernet / IPv4 / TCP / UDP / ICMP / DNS, con cálculo de
checksums, y lee/escribe PCAP clásico. No depende de Scapy. La lógica de parseo
es compatible campo a campo con ``analizar_pcaps.parse`` del repositorio.
"""
from __future__ import annotations

from .checksums import checksum16, ipv4_checksum, l4_checksum
from .packet import (
    DNSQuestion,
    EthFrame,
    ICMPSeg,
    IPv4Packet,
    TCPSeg,
    UDPSeg,
    build_dns_query,
    build_eth,
    build_icmp_echo,
    build_tcp,
    build_udp,
    decode,
    flags_str,
)
from .pcap import PcapReader, PcapWriter, pcap_sha256, read_packets

__all__ = [
    "checksum16", "ipv4_checksum", "l4_checksum",
    "EthFrame", "IPv4Packet", "TCPSeg", "UDPSeg", "ICMPSeg", "DNSQuestion",
    "decode", "flags_str",
    "build_eth", "build_tcp", "build_udp", "build_icmp_echo", "build_dns_query",
    "PcapReader", "PcapWriter", "read_packets", "pcap_sha256",
]
