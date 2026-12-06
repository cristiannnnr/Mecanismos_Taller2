"""Puerto espejo (SPAN) para capturar el tráfico conmutado del puente.

Capturar en el maestro del puente (``br0``) no ve de forma fiable el tráfico
unicast reenviado entre puertos. La solución estándar es un puerto espejo:
se replica el *ingress* de cada puerto del puente hacia una interfaz ``dummy``
(``span``) con ``tc ... action mirred``, y se captura en ``span``. Replicar solo
el ingress garantiza que cada trama se copie una sola vez (cada trama entra al
switch por exactamente un puerto).
"""
from __future__ import annotations

from .. import config

SPAN_IF = "span"


def setup_commands() -> list[list[str]]:
    """Comandos (en el namespace del switch) para crear el puerto espejo."""
    sw = config.LAB_BRIDGE
    cmds: list[list[str]] = [
        ["ip", "netns", "exec", sw, "ip", "link", "add", SPAN_IF, "type", "dummy"],
        ["ip", "netns", "exec", sw, "ip", "link", "set", SPAN_IF, "up"],
    ]
    for n in config.NODES.values():
        port = n.veth_host  # v-<node>, el extremo del veth en el puente
        cmds.append(["ip", "netns", "exec", sw, "tc", "qdisc", "add", "dev", port, "clsact"])
        cmds.append(["ip", "netns", "exec", sw, "tc", "filter", "add", "dev", port,
                     "ingress", "protocol", "all", "matchall",
                     "action", "mirred", "egress", "mirror", "dev", SPAN_IF])
    return cmds


def is_configured(runner_exec) -> bool:
    """¿Ya existe el puerto espejo? ``runner_exec(cmd)`` devuelve un objeto con ``returncode``.

    Importa para ser idempotente: cada ``tc filter add`` repetido crea un filtro nuevo,
    y con dos filtros cada paquete se replicaría dos veces en ``span``.
    """
    res = runner_exec(["ip", "netns", "exec", config.LAB_BRIDGE, "ip", "link", "show", SPAN_IF])
    return res.returncode == 0


def run_setup(runner_exec) -> bool:
    """Crea el puerto espejo solo si falta. Devuelve True si lo creó ahora."""
    if is_configured(runner_exec):
        return False
    for cmd in setup_commands():
        runner_exec(cmd)
    return True
