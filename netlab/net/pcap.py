"""Lectura y escritura de PCAP clásico (formato libpcap).

Compatible con la lectura de ``analizar_pcaps.read_pcap``: soporta magic
little/big endian y resolución de microsegundos o nanosegundos. La escritura
usa microsegundos (magic 0xA1B2C3D4), DLT_EN10MB (Ethernet).
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable, Iterator

_GLOBAL_HDR = struct.Struct("<IHHiIII")  # magic, vmaj, vmin, tz, sig, snaplen, net
_REC_HDR_LE = struct.Struct("<IIII")
_REC_HDR_BE = struct.Struct(">IIII")

MAGIC_US = 0xA1B2C3D4
MAGIC_NS = 0xA1B23C4D
DLT_EN10MB = 1


@dataclass
class CapturedPacket:
    index: int
    ts: float          # segundos desde epoch (o relativo, según la fuente)
    data: bytes        # trama completa (Ethernet)

    def __len__(self) -> int:
        return len(self.data)


class PcapReader:
    """Itera paquetes de un archivo PCAP clásico."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._endian = "<"
        self._div = 1e6
        self.link_type = DLT_EN10MB

    def __enter__(self) -> "PcapReader":
        self._fh = open(self.path, "rb")
        self._read_global_header(self._fh)
        return self

    def __exit__(self, *exc) -> None:
        self._fh.close()

    def _read_global_header(self, fh: BinaryIO) -> None:
        gh = fh.read(24)
        if len(gh) < 24:
            raise ValueError(f"{self.path}: cabecera PCAP incompleta")
        magic = struct.unpack("<I", gh[:4])[0]
        if magic in (MAGIC_US, MAGIC_NS):
            self._endian = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            self._endian = ">"
        else:
            raise ValueError(f"{self.path}: magic PCAP desconocido 0x{magic:08x}")
        self._div = 1e9 if magic in (MAGIC_NS, 0x4D3CB2A1) else 1e6
        # snaplen/network en offset 16/20
        self.link_type = struct.unpack(self._endian + "I", gh[20:24])[0]

    def __iter__(self) -> Iterator[CapturedPacket]:
        rec = _REC_HDR_LE if self._endian == "<" else _REC_HDR_BE
        n = 0
        while True:
            hdr = self._fh.read(16)
            if len(hdr) < 16:
                break
            ts, us, incl, _orig = rec.unpack(hdr)
            data = self._fh.read(incl)
            if len(data) < incl:
                break
            n += 1
            yield CapturedPacket(n, ts + us / self._div, data)


def read_packets(path: str | Path) -> list[CapturedPacket]:
    with PcapReader(path) as reader:
        return list(reader)


class PcapWriter:
    """Escribe un PCAP clásico con marcas de tiempo en microsegundos.

    Con ``live=True`` vuelca cada paquete al disco en cuanto se escribe, para que
    otro proceso (tcpdump/tshark/Wireshark leyendo el archivo mientras crece)
    lo vea en vivo. Cuesta un ``flush`` por paquete, aceptable a las tasas del lab.
    """

    def __init__(self, path: str | Path, link_type: int = DLT_EN10MB, snaplen: int = 65535,
                 live: bool = False):
        self.path = Path(path)
        self.link_type = link_type
        self.snaplen = snaplen
        self.live = live
        self._fh: BinaryIO | None = None

    def __enter__(self) -> "PcapWriter":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = open(self.path, "wb")
        self._fh.write(_GLOBAL_HDR.pack(MAGIC_US, 2, 4, 0, 0, self.snaplen, self.link_type))
        self._fh.flush()  # la cabecera global debe estar visible desde el primer instante
        return self

    def __exit__(self, *exc) -> None:
        if self._fh:
            self._fh.flush()
            self._fh.close()

    def write(self, data: bytes, ts: float) -> None:
        assert self._fh is not None, "usar dentro de 'with PcapWriter(...)'"
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1_000_000:  # redondeo que desborda el segundo
            sec += 1
            usec -= 1_000_000
        self._fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
        self._fh.write(data)
        if self.live:
            self._fh.flush()

    def write_all(self, packets: Iterable[tuple[bytes, float]]) -> None:
        for data, ts in packets:
            self.write(data, ts)


def pcap_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
