"""Generación de los comandos que construyen y desmontan la topología del lab.

Produce listas de argumentos ``ip``/``sysctl`` (sin ``sudo`` ni ``unshare``: eso
lo decide quien ejecute). La topología reproduce la de la guía: un puente
``br0`` dentro del namespace ``lab-sw`` y un namespace por nodo conectado por un
par veth. No hay reenvío ni ruta a Internet.
"""
from __future__ import annotations

from .. import config

Command = list[str]


def _netns_exec(ns: str, *args: str) -> Command:
    return ["ip", "netns", "exec", ns, *args]


def build_commands() -> list[Command]:
    """Secuencia ordenada de comandos para levantar toda la topología."""
    cmds: list[Command] = []
    sw = config.LAB_BRIDGE  # "lab-sw"
    br = config.LAB_BRIDGE_IF  # "br0"

    # 1) namespace del switch y el puente
    cmds.append(["ip", "netns", "add", sw])
    # Sin IPv6 también en el switch (antes de crear br0/span): las capturas deben traer solo
    # ARP + IPv4 del laboratorio; la autoconfiguración IPv6 de la interfaz del puente
    # (Router Solicitation, MLD) aparecía en Wireshark como tráfico que no es del caso.
    cmds.append(_netns_exec(sw, "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"))
    cmds.append(_netns_exec(sw, "sysctl", "-q", "-w", "net.ipv6.conf.default.disable_ipv6=1"))
    cmds.append(_netns_exec(sw, "ip", "link", "add", br, "type", "bridge"))
    cmds.append(_netns_exec(sw, "ip", "link", "set", br, "up"))
    # Evitar que el netfilter de puente (br_netfilter, usado por Docker) filtre
    # el tráfico del lab. Es "best effort": puede no existir en este netns.
    for key in ("bridge-nf-call-iptables", "bridge-nf-call-ip6tables", "bridge-nf-call-arptables"):
        cmds.append(_netns_exec(sw, "sysctl", "-q", "-w", f"net.bridge.{key}=0"))

    # 2) un namespace por nodo, conectado al puente
    for n in config.NODES.values():
        cmds.append(["ip", "netns", "add", n.name])
        # Sin IPv6: las PCAP del informe son IPv4 puras; esto evita el ruido de
        # autoconfiguración (ND/MLD/RS) y deja capturas limpias y comparables.
        cmds.append(_netns_exec(n.name, "sysctl", "-q", "-w", "net.ipv6.conf.all.disable_ipv6=1"))
        cmds.append(_netns_exec(n.name, "sysctl", "-q", "-w", "net.ipv6.conf.default.disable_ipv6=1"))
        # par veth: extremo del puente (en lab-sw) y extremo del nodo
        cmds.append(["ip", "link", "add", n.veth_host, "type", "veth", "peer", "name", n.veth_ns])
        cmds.append(["ip", "link", "set", n.veth_host, "netns", sw])
        cmds.append(_netns_exec(sw, "ip", "link", "set", n.veth_host, "master", br))
        cmds.append(_netns_exec(sw, "ip", "link", "set", n.veth_host, "up"))
        cmds.append(["ip", "link", "set", n.veth_ns, "netns", n.name])
        cmds.append(_netns_exec(n.name, "ip", "link", "set", n.veth_ns, "address", n.mac))
        cmds.append(_netns_exec(n.name, "ip", "addr", "add", f"{n.ip}/{config.PREFIXLEN}", "dev", n.veth_ns))
        cmds.append(_netns_exec(n.name, "ip", "link", "set", n.veth_ns, "up"))
        cmds.append(_netns_exec(n.name, "ip", "link", "set", "lo", "up"))

    # 3) ruta por defecto hacia el gateway (que no reenvía). El gateway no la pone.
    gw_ip = config.NODES["gw"].ip
    for n in config.NODES.values():
        if n.short == "gw":
            continue
        cmds.append(_netns_exec(n.name, "ip", "route", "add", "default", "via", gw_ip))

    # 4) asegurar que el gateway NO reenvía
    cmds.append(_netns_exec(config.NODES["gw"].name, "sysctl", "-q", "-w", "net.ipv4.ip_forward=0"))
    return cmds


def teardown_commands() -> list[Command]:
    """Comandos para borrar todos los namespaces del lab (idempotente)."""
    cmds: list[Command] = []
    for n in config.NODES.values():
        cmds.append(["ip", "netns", "del", n.name])
    cmds.append(["ip", "netns", "del", config.LAB_BRIDGE])
    return cmds


def expected_namespaces() -> list[str]:
    return [config.LAB_BRIDGE] + [n.name for n in config.NODES.values()]
