"""doctor — diagnóstico del entorno de ejecución de netlab.

Comprueba qué modos son posibles (``replay`` sin privilegios, ``lab`` con
namespaces) y enumera las acciones que requieren aprobación del usuario
(instalar tshark/wireshark/bind9, o usar sudo si pide contraseña). No modifica
nada del sistema; solo lee.
"""
from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from enum import Enum

from . import config


class Status(str, Enum):
    OK = "OK"
    WARN = "WARN"
    FAIL = "FAIL"


_SYMBOL = {Status.OK: "✓", Status.WARN: "!", Status.FAIL: "✗"}


@dataclass
class Check:
    name: str
    status: Status
    detail: str = ""


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, status: Status, detail: str = "") -> None:
        self.checks.append(Check(name, status, detail))

    @property
    def can_replay(self) -> bool:
        return not any(c.status is Status.FAIL for c in self.checks if c.name.startswith("py:"))

    @property
    def can_lab(self) -> bool:
        return self._status_of("bin:ip") is Status.OK and self._status_of("kernel:netns") is not Status.FAIL

    def _status_of(self, name: str) -> Status | None:
        for c in self.checks:
            if c.name == name:
                return c.status
        return None

    def worst(self) -> Status:
        if any(c.status is Status.FAIL for c in self.checks):
            return Status.FAIL
        if any(c.status is Status.WARN for c in self.checks):
            return Status.WARN
        return Status.OK


# ── Comprobaciones individuales ───────────────────────────────────────────────
_REQUIRED_PY = ["fastapi", "uvicorn", "websockets", "numpy", "yaml"]
_OPTIONAL_PY = ["sklearn", "pandas", "matplotlib", "httpx", "cryptography", "dns"]
_REQUIRED_BIN = ["ip", "tcpdump", "ss"]
_OPTIONAL_BIN = ["nft", "iptables", "dig", "openssl", "setpriv", "named-checkconf"]
_INSTALL_BIN = {"tshark": "tshark", "wireshark": "wireshark", "named": "bind9"}


def _check_python(rep: Report) -> None:
    import importlib.util

    for mod in _REQUIRED_PY:
        ok = importlib.util.find_spec(mod) is not None
        rep.add(f"py:{mod}", Status.OK if ok else Status.FAIL,
                "" if ok else "módulo requerido ausente en el .venv")
    for mod in _OPTIONAL_PY:
        ok = importlib.util.find_spec(mod) is not None
        rep.add(f"py:{mod}", Status.OK if ok else Status.WARN,
                "" if ok else "opcional; algún caso lo usa")


def _check_binaries(rep: Report) -> None:
    for b in _REQUIRED_BIN:
        path = shutil.which(b) or shutil.which(b, path="/usr/sbin:/sbin:" + os.environ.get("PATH", ""))
        rep.add(f"bin:{b}", Status.OK if path else Status.FAIL, path or "no encontrado (requerido)")
    for b in _OPTIONAL_BIN:
        path = shutil.which(b) or shutil.which(b, path="/usr/sbin:/sbin:" + os.environ.get("PATH", ""))
        rep.add(f"bin:{b}", Status.OK if path else Status.WARN, path or "no encontrado (opcional)")
    for b, pkg in _INSTALL_BIN.items():
        path = shutil.which(b) or shutil.which(b, path="/usr/sbin:/sbin:" + os.environ.get("PATH", ""))
        rep.add(f"bin:{b}", Status.OK if path else Status.WARN,
                path or f"ausente; 'sudo apt install {pkg}' REQUIERE tu aprobación")


def _check_sudo(rep: Report) -> None:
    try:
        r = subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=5)
        if r.returncode == 0:
            rep.add("sudo", Status.OK, "sudo sin contraseña disponible")
        else:
            rep.add("sudo", Status.WARN,
                    "sudo pide contraseña; ejecuta 'sudo -v' antes de 'netlab lab up'")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        rep.add("sudo", Status.WARN, "sudo no disponible; el modo lab no funcionará")


def _check_netns(rep: Report) -> None:
    # /proc/self/ns/net existe en cualquier kernel con namespaces.
    ok = os.path.exists("/proc/self/ns/net")
    rep.add("kernel:netns", Status.OK if ok else Status.FAIL,
            "soporte de network namespaces" if ok else "sin soporte netns")
    # ¿unshare -rn (user+net namespace) sin privilegios? fallback útil.
    try:
        r = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=5)
        if r.returncode == 0:
            rep.add("kernel:userns", Status.OK, "unshare -rn disponible (fallback sin sudo)")
        else:
            rep.add("kernel:userns", Status.WARN, "unshare -rn no permitido")
    except (FileNotFoundError, subprocess.TimeoutExpired):
        rep.add("kernel:userns", Status.WARN, "unshare no disponible")


def _check_subnet_collision(rep: Report) -> None:
    """Avisa si 192.168.50.0/24 ya está en uso en el namespace raíz."""
    try:
        r = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        rep.add("net:subnet", Status.WARN, "no se pudo inspeccionar direcciones")
        return
    collision = False
    for line in r.stdout.splitlines():
        for tok in line.split():
            if "/" in tok:
                try:
                    net = ipaddress.ip_interface(tok).network
                except ValueError:
                    continue
                if net.version == 4 and net.overlaps(config.LAB_SUBNET):
                    collision = True
    rep.add("net:subnet", Status.WARN if collision else Status.OK,
            f"{config.LAB_SUBNET} ya en uso en el host" if collision
            else f"{config.LAB_SUBNET} libre en el namespace raíz")


def _check_existing_lab(rep: Report) -> None:
    try:
        r = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True, timeout=5)
        labs = [ln.split()[0] for ln in r.stdout.splitlines()
                if ln.strip().startswith(config.LAB_NS_PREFIX)]
    except (FileNotFoundError, subprocess.TimeoutExpired):
        labs = []
    rep.add("lab:namespaces", Status.WARN if labs else Status.OK,
            f"ya existen: {', '.join(labs)} (usa 'netlab lab down')" if labs
            else "no hay namespaces lab-* activos")


def _check_wireshark_capture(rep: Report) -> None:
    """Wireshark instalado no implica que pueda capturar: ``dumpcap`` es del grupo wireshark."""
    from .capture import live_view

    if not live_view.find_binary("dumpcap"):
        return  # no hay Wireshark; ya lo avisan los chequeos de binarios
    if live_view.dumpcap_usable():
        rep.add("wireshark:captura", Status.OK, "tu usuario puede ejecutar dumpcap (captura en vivo)")
    else:
        rep.add("wireshark:captura", Status.WARN,
                "dumpcap solo lo ejecuta el grupo 'wireshark' y tu usuario no está en él; "
                f"sin eso Wireshark no captura en vivo. Arreglo: {live_view.WIRESHARK_GROUP_FIX}")
    gui = live_view.gui_available()
    rep.add("wireshark:pantalla", Status.OK if gui else Status.WARN,
            "hay pantalla gráfica para la GUI" if gui else "sin DISPLAY/WAYLAND_DISPLAY: usa tshark/tcpdump")


def _check_evidence_safety(rep: Report) -> None:
    ok = config.EVIDENCIAS.is_dir()
    rep.add("repo:evidencias", Status.OK if ok else Status.WARN,
            "evidencias/ presente (solo lectura)" if ok else "evidencias/ no encontrada")


def run() -> Report:
    rep = Report()
    _check_python(rep)
    _check_binaries(rep)
    _check_sudo(rep)
    _check_wireshark_capture(rep)
    _check_netns(rep)
    _check_subnet_collision(rep)
    _check_existing_lab(rep)
    _check_evidence_safety(rep)
    return rep


# ── Presentación ──────────────────────────────────────────────────────────────
_ANSI = {Status.OK: "\x1b[32m", Status.WARN: "\x1b[33m", Status.FAIL: "\x1b[31m"}
_RESET = "\x1b[0m"


def format_report(rep: Report, color: bool = True) -> str:
    lines = ["netlab doctor — diagnóstico del entorno", "=" * 48]
    for c in rep.checks:
        sym = _SYMBOL[c.status]
        tag = f"{_ANSI[c.status]}{sym}{_RESET}" if color else sym
        lines.append(f" [{tag}] {c.name:<22} {c.detail}")
    lines.append("-" * 48)
    lines.append(f" Modo replay (sin privilegios): {'disponible' if rep.can_replay else 'NO disponible'}")
    lines.append(f" Modo lab (namespaces):         {'disponible (con sudo)' if rep.can_lab else 'NO disponible'}")
    approvals = [c.detail for c in rep.checks if "REQUIERE tu aprobación" in c.detail]
    if approvals:
        lines.append("")
        lines.append(" Acciones que requieren tu aprobación explícita:")
        for a in approvals:
            lines.append(f"   - {a}")
    if rep._status_of("sudo") is Status.WARN:
        lines.append("   - 'sudo -v' antes del primer 'netlab lab up' (sudo pide contraseña)")
    lines.append("=" * 48)
    lines.append(f" Estado general: {rep.worst().value}")
    return "\n".join(lines)
