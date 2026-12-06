"""Muestreador de componentes de red (solo lectura, lista blanca de comandos).

Alimenta la pestaña «Componentes» del panel con el estado real de los nodos:
sockets en escucha, reglas ``nft`` con contadores, tabla de MAC del puente,
vecinos ARP, estadísticas de interfaz y conntrack. No modifica nada: cada
comando está en una lista blanca y es de solo lectura.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass

# Lista blanca: nombre lógico -> (argv de solo lectura, descripción).
_SAMPLES: dict[str, tuple[list[str], str]] = {
    "sockets_tcp": (["ss", "-tanp"], "Sockets TCP (escucha y establecidos)"),
    "sockets_udp": (["ss", "-uanp"], "Sockets UDP"),
    "socket_summary": (["ss", "-s"], "Resumen de sockets por estado"),
    "nft_ruleset": (["nft", "list", "ruleset"], "Reglas nftables con contadores"),
    "bridge_fdb": (["bridge", "fdb", "show"], "Tabla de MAC aprendidas (fdb)"),
    "arp": (["ip", "neigh"], "Vecinos ARP/ND"),
    "iface_stats": (["ip", "-s", "link"], "Estadísticas por interfaz"),
    "routes": (["ip", "route"], "Tabla de rutas"),
    "conntrack": (["cat", "/proc/net/nf_conntrack"], "Seguimiento de conexiones"),
    "syn_recv": (["ss", "-tan", "state", "syn-recv"], "Conexiones medio abiertas (SYN_RECV)"),
}


@dataclass
class Sample:
    name: str
    description: str
    output: str
    ok: bool


def _run(argv: list[str], netns: str | None, timeout: float = 5.0) -> tuple[bool, str]:
    cmd = (["ip", "netns", "exec", netns] if netns else []) + argv
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return False, f"(binario no disponible: {argv[0]})"
    except subprocess.TimeoutExpired:
        return False, "(tiempo agotado)"
    out = r.stdout.strip() or r.stderr.strip()
    return r.returncode == 0, out


def sample(name: str, netns: str | None = None) -> Sample:
    if name not in _SAMPLES:
        raise KeyError(f"muestra no permitida: {name!r}. Opciones: {', '.join(_SAMPLES)}")
    argv, desc = _SAMPLES[name]
    ok, out = _run(argv, netns)
    return Sample(name, desc, out, ok)


def sample_many(names: list[str], netns: str | None = None) -> list[Sample]:
    return [sample(n, netns) for n in names]


def available() -> list[str]:
    return list(_SAMPLES)
