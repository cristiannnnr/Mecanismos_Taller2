"""CLI del laboratorio persistente: ``netlab lab <acción>``.

Acciones: ``up``, ``down``, ``status``, ``selftest``, ``panic`` y los visores
``wireshark``, ``tshark``, ``tcpdump`` (ven en vivo el puerto espejo del lab).

``selftest`` corre sin privilegios (user namespace). ``up``/``down`` crean y borran
namespaces *persistentes* (``ip netns``) y necesitan permisos de administrador:

* Si ya eres root, no usa sudo.
* Si ``sudo`` no pide contraseña, lo usa directamente.
* Si hay una terminal interactiva, ejecuta ``sudo -v`` para que ``sudo`` te pida la
  contraseña (una sola vez; se reutiliza ~15 min).
* Sin terminal (por ejemplo, un agente), explica qué comando ejecutar a mano.

``up`` es idempotente y hace *rollback*: si un comando falla, desmonta lo que alcanzó
a crear y muestra qué comando falló y por qué, en vez de dejar un laboratorio a medias.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from typing import Callable

from .. import config, guard
from ..capture import live_view, mirror
from . import runner
from .topology import build_commands, expected_namespaces, teardown_commands

Command = list[str]
Executor = Callable[[Command], "subprocess.CompletedProcess[str]"]


def _print(msg: str) -> None:
    print(f"[lab] {msg}")


# ── Privilegios ────────────────────────────────────────────────────────────────
def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def acquire_privileges(interactive: bool | None = None) -> list[str] | None:
    """Prefijo de comando que da permisos de administrador, o ``None`` si no se logró.

    * root ................ ``[]``              (sin sudo)
    * sudo sin contraseña . ``["sudo", "-n"]``
    * terminal interactiva  ``["sudo"]``        (tras un ``sudo -v`` que pide la clave)
    * nada de lo anterior . ``None``            (con instrucciones)
    """
    if is_root():
        return []
    if runner.sudo_passwordless():
        return ["sudo", "-n"]
    tty = sys.stdin.isatty() if interactive is None else interactive
    if tty and runner.which("sudo"):
        _print("Se necesitan permisos de administrador para los namespaces persistentes.")
        _print("sudo te pedirá tu contraseña (la de tu usuario, no se muestra al escribir):")
        rc = subprocess.call(["sudo", "-v"])
        if rc == 0:
            return ["sudo"]
        _print("sudo no se autenticó (contraseña incorrecta o sin permiso de sudo).")
        return None
    _print("sudo pide contraseña y aquí no hay una terminal interactiva donde escribirla.")
    _print("Ejecuta tú el comando en una terminal normal, por ejemplo:")
    _print("    bin/netlab lab up")
    return None


def _default_executor(prefix: list[str]) -> Executor:
    def run(cmd: Command) -> "subprocess.CompletedProcess[str]":
        return subprocess.run([*prefix, *cmd], capture_output=True, text=True)
    return run


# ── Construcción / desmontaje ──────────────────────────────────────────────────
def _tolerated(cmd: Command) -> bool:
    """Comandos que pueden fallar sin romper el lab (sysctl de módulos opcionales)."""
    return "sysctl" in cmd


def apply_commands(commands: list[Command], executor: Executor,
                   tolerated: Callable[[Command], bool] = _tolerated) -> tuple[bool, str]:
    """Ejecuta en orden. Devuelve ``(True, "")`` o ``(False, "comando\\nstderr")`` al primer fallo."""
    for cmd in commands:
        res = executor(cmd)
        if res.returncode != 0 and not tolerated(cmd):
            return False, f"{' '.join(cmd)}\n{(res.stderr or '').strip()}"
    return True, ""


def teardown(executor: Executor) -> None:
    """Borra namespaces y restos de interfaces en el namespace raíz (idempotente)."""
    for cmd in teardown_commands():
        executor(cmd)
    # Si un intento anterior murió entre 'ip link add' y 'ip link set ... netns',
    # los extremos del veth quedan en el namespace raíz.
    for n in config.NODES.values():
        for ifname in (n.veth_host, n.veth_ns):
            if executor(["ip", "link", "show", ifname]).returncode == 0:
                executor(["ip", "link", "del", ifname])


def lab_healthy(executor: Executor) -> bool:
    """¿El lab está completo y conecta? (analista → servidor web)."""
    res = executor(["ip", "netns", "exec", "lab-analyst", "ping", "-c1", "-W1",
                    config.NODES["web"].ip])
    return res.returncode == 0


def _present() -> list[str]:
    expected = set(expected_namespaces())
    return [ns for ns in runner.ip_netns_list() if ns in expected]


def _next_steps() -> None:
    _print("Laboratorio listo. Siguientes pasos:")
    _print("  Ver el tráfico en Wireshark (GUI):   bin/netlab lab wireshark")
    _print("  Ver el tráfico como texto:           bin/netlab lab tcpdump")
    _print("  Generar tráfico a mano:              sudo ip netns exec lab-analyst ping 192.168.50.20")
    _print("  Correr un caso dentro de este lab:   bin/netlab run caso7 --persistent --quick")
    _print("  Desmontar:                           bin/netlab lab down")


def cmd_up(executor: Executor | None = None) -> int:
    prefix: list[str] | None = [] if executor is not None else acquire_privileges()
    if prefix is None:
        return 2
    ex = executor or _default_executor(prefix)

    present = _present()
    expected = set(expected_namespaces())
    if present and set(present) >= expected and lab_healthy(ex):
        _print("el laboratorio ya estaba arriba y responde.")
        _next_steps()
        return 0
    if present:
        _print(f"hay restos de un intento anterior ({', '.join(sorted(present))}); limpiando…")
        teardown(ex)

    guard.clear_panic()
    _print("creando el laboratorio persistente…")
    ok, err = apply_commands(build_commands(), ex)
    if not ok:
        _print("FALLÓ la creación; desmontando lo que se alcanzó a crear (rollback).")
        _print("Comando que falló y su error:")
        for ln in err.splitlines():
            _print(f"    {ln}")
        teardown(ex)
        return 1

    # Puerto espejo: sin él, Wireshark/tcpdump no tienen nada que mirar.
    ok, err = apply_commands(mirror.setup_commands(), ex, tolerated=lambda c: False)
    if not ok:
        _print("AVISO: el laboratorio está arriba pero no se pudo crear el puerto espejo 'span':")
        for ln in err.splitlines():
            _print(f"    {ln}")
        _print("Sin 'span', los visores no verán tráfico. Revisa que 'tc' (iproute2) esté instalado.")

    if lab_healthy(ex):
        _print("conectividad analista → servidor web: OK")
    else:
        _print("AVISO: el laboratorio se creó pero el ping analista → servidor web falló.")
    _next_steps()
    return 0


def cmd_down(executor: Executor | None = None) -> int:
    guard.clear_panic()
    if executor is None:
        # Si no hay nada que borrar ni restos conocidos, no pedimos sudo en vano.
        if not _present() and not _root_ns_leftovers():
            _print("no hay laboratorio persistente activo; nada que desmontar.")
            return 0
        prefix = acquire_privileges()
        if prefix is None:
            return 2
        ex = _default_executor(prefix)
    else:
        ex = executor
    teardown(ex)
    left = _present()
    if left:
        _print(f"AVISO: siguen existiendo namespaces: {', '.join(left)}")
        return 1
    _print("laboratorio desmontado.")
    return 0


def _root_ns_leftovers() -> list[str]:
    """Interfaces del lab que quedaron sueltas en el namespace raíz (visible sin sudo)."""
    try:
        out = subprocess.run(["ip", "-br", "link"], capture_output=True, text=True, timeout=5).stdout
    except Exception:  # noqa: BLE001
        return []
    names = {n.veth_host for n in config.NODES.values()} | {n.veth_ns for n in config.NODES.values()}
    return [ln.split()[0].split("@")[0] for ln in out.splitlines() if ln.split() and ln.split()[0].split("@")[0] in names]


# ── Estado ───────────────────────────────────────────────────────────────────
def cmd_status() -> int:
    present = _present()
    expected = expected_namespaces()
    _print(f"usuario: {'root' if is_root() else os.environ.get('USER', '?')}")
    _print(f"modo rootless (sin sudo) disponible: {'sí' if runner.rootless_available() else 'no'}")
    _print(f"sudo sin contraseña: {'sí' if runner.sudo_passwordless() else 'no (se pedirá al hacer lab up)'}")
    if present:
        missing = sorted(set(expected) - set(present))
        _print(f"namespaces persistentes: {', '.join(sorted(present))}")
        if missing:
            _print(f"  INCOMPLETO, faltan: {', '.join(missing)}  → ejecuta 'bin/netlab lab up' (repara solo)")
        else:
            _print("  laboratorio completo")
    else:
        _print("no hay namespaces persistentes (es lo normal si solo usas 'netlab run' sin --persistent).")
    leftovers = _root_ns_leftovers()
    if leftovers:
        _print(f"interfaces sueltas en el namespace raíz: {', '.join(leftovers)}  → 'bin/netlab lab down'")

    _print("visores externos:")
    for tool in ("tcpdump", "tshark", "wireshark", "dumpcap"):
        path = live_view.find_binary(tool)
        _print(f"  {tool:<10} {path or 'NO instalado'}")
    if live_view.find_binary("dumpcap"):
        if live_view.dumpcap_usable():
            _print("  Wireshark puede capturar en vivo (tu usuario puede ejecutar dumpcap).")
        else:
            _print("  ⚠ Wireshark NO puede capturar en vivo: tu usuario no está en el grupo 'wireshark'")
            _print("    (dumpcap está instalado pero solo lo ejecuta ese grupo).")
            _print(f"    Arréglalo una vez:  {live_view.WIRESHARK_GROUP_FIX}")
    if guard.panic_engaged():
        _print("¡INTERRUPTOR DE PÁNICO ACTIVO! usa 'netlab lab down' para limpiarlo.")
    return 0


def cmd_selftest() -> int:
    if not runner.rootless_available():
        _print("este sistema no permite user namespaces sin privilegios; "
               "usa 'bin/netlab lab up' (necesita sudo).")
        return 1
    _print("selftest rootless: levantando topología efímera en un user namespace…")
    rc = runner.rootless_python("netlab.lab._inside", "selftest")
    _print("selftest OK" if rc == 0 else "selftest FALLÓ")
    return rc


def cmd_panic() -> int:
    guard.engage_panic("labctl panic")
    _print("pánico activado: toda emisión queda bloqueada por el guard.")
    if _present():
        prefix = acquire_privileges()
        if prefix is not None:
            teardown(_default_executor(prefix))
            _print("namespaces persistentes desmontados.")
    guard.clear_panic()
    _print("listo. (El pánico se limpia tras desmontar.)")
    return 0


# ── Visores sobre el laboratorio persistente ─────────────────────────────────────
def view_commands(kind: str, prefix: list[str]) -> tuple[Command, Command]:
    """(alimentador, visor): el alimentador (root) vuelca el puerto espejo como PCAP a
    stdout; el visor (tu usuario) lo lee por stdin."""
    feeder = [*prefix, "ip", "netns", "exec", config.LAB_BRIDGE, "tcpdump", "-Z", "root", "-U",
              "-nn", "-i", mirror.SPAN_IF, "-w", "-"]
    viewer = live_view.plan_viewer(kind)
    return feeder, viewer.argv


def cmd_view(kind: str) -> int:
    if kind == "wireshark" and not live_view.dumpcap_usable() and live_view.find_binary("dumpcap"):
        _print("Wireshark no puede capturar en vivo con tu usuario (dumpcap solo lo ejecuta el grupo 'wireshark').")
        _print(f"Arréglalo una vez:  {live_view.WIRESHARK_GROUP_FIX}")
        _print("Alternativas ya mismo:  bin/netlab lab tshark   |   bin/netlab lab tcpdump")
        return 2
    viewer = live_view.plan_viewer(kind)
    if not viewer.argv:
        for m in viewer.messages:
            _print(m)
        return 2
    if not _present():
        _print("el laboratorio persistente no está arriba. Primero:  bin/netlab lab up")
        return 2
    prefix = acquire_privileges()
    if prefix is None:
        return 2

    feeder_cmd, viewer_cmd = view_commands(kind, prefix)
    err = tempfile.NamedTemporaryFile(prefix="netlab_feeder_", suffix=".log", delete=False)
    _print(f"viendo el puerto espejo del lab con {kind}. Genera tráfico en otra terminal, p. ej.:")
    _print("    sudo ip netns exec lab-analyst ping 192.168.50.20")
    feeder = subprocess.Popen(feeder_cmd, stdout=subprocess.PIPE, stderr=err)
    try:
        view = subprocess.Popen(viewer_cmd, stdin=feeder.stdout,
                                stderr=subprocess.DEVNULL if viewer.gui else None)
        feeder.stdout.close()
        view.wait()
    except KeyboardInterrupt:
        pass
    finally:
        for p in (feeder,):
            if p.poll() is None:
                p.terminate()
        err.close()
    if feeder.returncode not in (0, None, -15):
        try:
            detail = open(err.name, encoding="utf-8", errors="replace").read().strip()
        except OSError:
            detail = ""
        if detail:
            _print("el alimentador de captura terminó con error:")
            for ln in detail.splitlines()[-5:]:
                _print(f"    {ln}")
    return 0


_ACTIONS: dict[str, Callable[[], int]] = {
    "up": cmd_up, "down": cmd_down, "status": cmd_status,
    "selftest": cmd_selftest, "panic": cmd_panic,
    "wireshark": lambda: cmd_view("wireshark"),
    "tshark": lambda: cmd_view("tshark"),
    "tcpdump": lambda: cmd_view("tcpdump"),
}


def main(action: str) -> int:
    config.ensure_runtime_dirs()
    fn = _ACTIONS.get(action)
    if fn is None:
        sys.stderr.write(f"acción desconocida: {action}\n")
        return 2
    return fn()
