"""Visores externos en vivo: tcpdump, tshark y Wireshark.

Un PCAP que crece en disco (el agente de captura lo escribe con ``flush`` por
paquete) se reenvía por la entrada estándar de un visor. Así el mismo tráfico
del laboratorio se ve en software externo sin necesitar ``sudo``.

Hechos medidos en este equipo (Ubuntu 24.04, Wireshark 4.2.2):

* ``tcpdump -r -`` y ``tshark -r -`` leen un PCAP por stdin sin privilegios.
* ``wireshark -k -i -`` y ``tshark -i -`` pasan por ``dumpcap``. En Debian/Ubuntu
  ``dumpcap`` es ``root:wireshark`` con modo ``0754``: quien no pertenece al grupo
  ``wireshark`` obtiene «Couldn't run dumpcap in child process: Permission
  denied». Por eso, sin ese grupo, la GUI no puede capturar en vivo; en ese caso
  se abre el PCAP terminado con ``wireshark -r`` (modo archivo, no usa dumpcap).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

WIRESHARK_GROUP_FIX = (
    "sudo usermod -aG wireshark $USER   y luego cierra sesión y vuelve a entrar "
    "(o, para probar ya mismo en esta terminal: newgrp wireshark)"
)


def which(binary: str) -> str | None:
    """Ruta de un binario que este usuario PUEDE ejecutar (como ``shutil.which``)."""
    return shutil.which(binary) or shutil.which(binary, path="/usr/sbin:/sbin:/usr/bin:/bin")


def find_binary(binary: str) -> str | None:
    """Ruta de un binario que EXISTE en el PATH, aunque este usuario no pueda ejecutarlo.

    ``shutil.which`` descarta lo que no es ejecutable por el usuario, y eso oculta justo el
    caso que importa con ``dumpcap``: instalado pero reservado al grupo ``wireshark``.
    """
    found = which(binary)
    if found:
        return found
    dirs = os.environ.get("PATH", "").split(os.pathsep) + ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
    for d in dirs:
        cand = os.path.join(d, binary)
        if os.path.isfile(cand):
            return cand
    return None


def dumpcap_usable() -> bool:
    """¿Puede este usuario ejecutar ``dumpcap``? (requiere el grupo ``wireshark``)."""
    path = find_binary("dumpcap")
    return bool(path) and os.access(path, os.X_OK)


def gui_available() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


@dataclass
class Viewer:
    """Cómo lanzar un visor externo."""

    kind: str                       # tcpdump | tshark | wireshark
    argv: list[str]
    live: bool = True               # True: lee stdin mientras el PCAP crece; False: se abre al final
    gui: bool = False
    messages: list[str] = field(default_factory=list)


def plan_viewer(kind: str, final_pcap: Path | None = None, display_filter: str = "") -> Viewer:
    """Decide cómo lanzar ``kind`` en este equipo.

    Siempre devuelve un ``Viewer``. Si no se puede lanzar, ``argv`` queda vacío y
    ``messages`` explica por qué. Si se puede pero con limitaciones (Wireshark sin el
    grupo ``wireshark``), ``live`` es False y ``messages`` explica cómo arreglarlo.
    """
    if kind == "tcpdump":
        if not which("tcpdump"):
            return Viewer(kind, [], live=False, messages=["tcpdump no está instalado."])
        return Viewer(kind, ["tcpdump", "-l", "-nn", "-tttt", "-r", "-"])

    if kind == "tshark":
        if not which("tshark"):
            return Viewer(kind, [], live=False,
                          messages=["tshark no está instalado (sudo apt install tshark)."])
        # -r - (modo archivo por stdin): no pasa por dumpcap, funciona sin el grupo wireshark.
        argv = ["tshark", "-l", "-r", "-"]
        if display_filter:
            argv += ["-Y", display_filter]
        return Viewer(kind, argv)

    if kind == "wireshark":
        if not which("wireshark"):
            return Viewer(kind, [], live=False,
                          messages=["wireshark no está instalado (sudo apt install wireshark)."])
        if not gui_available():
            return Viewer(kind, [], live=False,
                          messages=["No hay pantalla gráfica (DISPLAY/WAYLAND_DISPLAY vacíos); "
                                    "usa --tshark o --tcpdump."])
        filt = ["-Y", display_filter] if display_filter else []
        if dumpcap_usable():
            return Viewer(kind, ["wireshark", "-k", "-i", "-", *filt], live=True, gui=True)
        # Sin acceso a dumpcap: no hay captura en vivo posible. Se abrirá el PCAP final.
        msgs = [
            "Wireshark no puede capturar en vivo: tu usuario no puede ejecutar 'dumpcap' "
            "(solo el grupo 'wireshark' puede).",
            f"Arréglalo una vez con:  {WIRESHARK_GROUP_FIX}",
            "Mientras tanto, al terminar el caso se abrirá el PCAP completo en Wireshark.",
        ]
        if final_pcap is None:
            return Viewer(kind, [], live=False, messages=msgs)
        return Viewer(kind, ["wireshark", "-r", str(final_pcap), *filt], live=False, gui=True,
                      messages=msgs)

    raise ValueError(f"visor desconocido: {kind}")


# ── Alimentación desde un PCAP que crece ──────────────────────────────────────
class FileTailFeeder(threading.Thread):
    """Copia a ``sink`` los bytes de un archivo que crece (como ``tail -f -c +0``)."""

    def __init__(self, path: Path, sink: BinaryIO, wait_for_file: float = 60.0, poll: float = 0.05):
        super().__init__(daemon=True)
        self.path = Path(path)
        self.sink = sink
        self.wait_for_file = wait_for_file
        self.poll = poll
        self._finish = threading.Event()
        self.bytes_sent = 0

    def finish(self) -> None:
        """Avisa que ya no habrá más datos: vacía lo pendiente y cierra el sink."""
        self._finish.set()

    def run(self) -> None:
        deadline = time.monotonic() + self.wait_for_file
        while not self.path.exists():
            if self._finish.is_set() or time.monotonic() > deadline:
                self._close()
                return
            time.sleep(self.poll)
        try:
            with open(self.path, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if chunk:
                        self.sink.write(chunk)
                        self.sink.flush()
                        self.bytes_sent += len(chunk)
                        continue
                    if self._finish.is_set():
                        break  # EOF y ya no hay más datos
                    time.sleep(self.poll)
        except (BrokenPipeError, ValueError, OSError):
            pass  # el visor se cerró
        finally:
            self._close()

    def _close(self) -> None:
        try:
            self.sink.close()
        except Exception:  # noqa: BLE001
            pass


class LiveViewer:
    """Un visor externo alimentado por un PCAP que crece (modo rootless, sin sudo)."""

    def __init__(self, viewer: Viewer, pcap: Path, stdout=None, log_path: Path | None = None):
        self.viewer = viewer
        self.pcap = Path(pcap)
        self.stdout = stdout
        self.log_path = log_path
        self.proc: subprocess.Popen | None = None
        self.feeder: FileTailFeeder | None = None
        self._log = None

    def start(self) -> None:
        v = self.viewer
        if not v.argv:
            return
        if not v.live:
            return  # se abrirá al terminar (open_final)
        stderr = subprocess.DEVNULL
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log = open(self.log_path, "wb")
            stderr = self._log
        self.proc = subprocess.Popen(
            v.argv, stdin=subprocess.PIPE, stdout=self.stdout, stderr=stderr,
            start_new_session=v.gui,  # la GUI sobrevive a netlab y a Ctrl-C
        )
        self.feeder = FileTailFeeder(self.pcap, self.proc.stdin)
        self.feeder.start()

    def stop(self, timeout: float = 8.0) -> None:
        """Termina la alimentación. Los visores de texto salen solos; la GUI queda abierta."""
        if self.feeder is not None:
            self.feeder.finish()
            self.feeder.join(timeout=timeout)
        if self.proc is not None and not self.viewer.gui:
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
        if self._log is not None:
            self._log.close()

    def open_final(self) -> None:
        """Visor no-en-vivo (p. ej. Wireshark sin grupo): abre el PCAP terminado."""
        v = self.viewer
        if v.live or not v.argv:
            return
        if not self.pcap.exists():
            print(f"[netlab] no se encontró la captura para abrir en {v.kind}: {self.pcap}")
            return
        subprocess.Popen(v.argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        print(f"[netlab] abriendo {v.kind} con la captura: {self.pcap}")
