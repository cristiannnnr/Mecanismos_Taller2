"""Punto de entrada que ejecuta acciones del laboratorio desde dentro de los namespaces.

Modo rootless (por defecto): lo invoca ``runner.rootless_python("netlab.lab._inside",
<accion>, ...)``. Aquí ya somos "root" dentro de un user namespace: montamos un
``/run/netns`` privado, construimos la topología y ejecutamos la acción pedida
(selftest o un escenario). Al terminar el proceso, los namespaces se destruyen solos.

Modo persistente (``scenario <caso> --attach``): se ejecuta como root real sobre los
namespaces que dejó ``netlab lab up``; no crea ni borra la topología.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

from .. import config
from .topology import build_commands, teardown_commands


def setup_namespaces(verbose: bool = False) -> None:
    """Monta /run/netns privado y construye la topología completa."""
    subprocess.run(["mount", "--make-rprivate", "/"], capture_output=True)
    subprocess.run(["mkdir", "-p", "/run/netns"], capture_output=True)
    subprocess.run(["mount", "-t", "tmpfs", "none", "/run/netns"], capture_output=True)
    for cmd in build_commands():
        res = subprocess.run(cmd, capture_output=True, text=True)
        # sysctl de bridge-nf puede fallar si el módulo no está; es tolerable.
        if res.returncode and "sysctl" not in cmd[2:3] and cmd[3:4] != ["sysctl"]:
            if "sysctl" not in " ".join(cmd):
                sys.stderr.write(f"[inside] aviso: {' '.join(cmd)}\n{res.stderr}")
        if verbose:
            sys.stderr.write(f"[inside] {' '.join(cmd)}\n")


def teardown_namespaces() -> None:
    for cmd in teardown_commands():
        subprocess.run(cmd, capture_output=True)


def _exec(ns: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["ip", "netns", "exec", ns, *args], capture_output=True, text=True)


def action_selftest() -> int:
    """Levanta la topología, prueba conectividad y aislamiento, e informa en JSON."""
    setup_namespaces()
    result: dict = {"ok": True, "ping": {}, "isolation": {}, "nodes": {}, "fdb": "", "errors": []}

    nodes = list(config.NODES.values())
    # Conectividad: cada nodo hace ping al servidor web (.20) y al gateway (.1).
    targets = {"web": config.NODES["web"].ip, "gw": config.NODES["gw"].ip}
    for n in nodes:
        for tname, tip in targets.items():
            if n.ip == tip:
                continue
            r = _exec(n.name, "ping", "-c1", "-W1", tip)
            ok = r.returncode == 0
            result["ping"][f"{n.short}->{tname}"] = ok
            if not ok:
                result["ok"] = False

    # Aislamiento: no debe haber ruta a Internet (8.8.8.8).
    r = _exec("lab-analyst", "ip", "route", "get", "8.8.8.8")
    no_route = (r.returncode != 0) or ("via 192.168.50.1" in r.stdout and "dev" in r.stdout)
    # Como el gateway no reenvía, incluso con ruta por defecto no hay salida real.
    result["isolation"]["default_route_only_via_gw"] = ("192.168.50.1" in r.stdout) or r.returncode != 0
    r2 = _exec("lab-analyst", "ping", "-c1", "-W1", "8.8.8.8")
    result["isolation"]["internet_unreachable"] = (r2.returncode != 0)
    if not result["isolation"]["internet_unreachable"]:
        result["ok"] = False
        result["errors"].append("se alcanzó Internet desde el lab (aislamiento roto)")

    # Direcciones por nodo y tabla fdb del puente.
    for n in nodes:
        r = _exec(n.name, "ip", "-br", "addr", "show", n.veth_ns)
        result["nodes"][n.short] = r.stdout.strip()
    fdb = _exec(config.LAB_BRIDGE, "bridge", "fdb", "show", "br", config.LAB_BRIDGE_IF)
    result["fdb"] = fdb.stdout.strip() or fdb.stderr.strip()

    print(json.dumps(result, ensure_ascii=False, indent=2))
    teardown_namespaces()
    return 0 if result["ok"] else 1


def chown_outputs_to_owner(case: str) -> int:
    """Si corremos como root por sudo, devuelve a tu usuario lo que escribimos.

    Sin esto, ``.netlab_run/<caso>`` y ``evidencias_vivo/<caso>`` quedarían de root y las
    siguientes ejecuciones normales (sin sudo) no podrían sobrescribirlos. El dueño llega
    en ``NETLAB_OWNER=uid:gid``. Devuelve cuántas rutas se cambiaron.
    """
    owner = os.environ.get("NETLAB_OWNER", "")
    if not owner or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return 0
    try:
        uid_s, gid_s = owner.split(":")
        uid, gid = int(uid_s), int(gid_s)
    except ValueError:
        return 0
    changed = 0
    roots = [config.RUNTIME_DIR, config.EVIDENCIAS_VIVO,
             config.RUNTIME_DIR / case, config.EVIDENCIAS_VIVO / case]
    for top in roots:
        if not top.exists():
            continue
        os.chown(top, uid, gid)
        changed += 1
        if top.name in (case,):
            for dirpath, dirnames, filenames in os.walk(top):
                for name in dirnames + filenames:
                    try:
                        os.chown(os.path.join(dirpath, name), uid, gid)
                        changed += 1
                    except OSError:
                        pass
    index = config.EVIDENCIAS_VIVO / "00_INDICE_HASHES_VIVO.txt"
    if index.exists():
        os.chown(index, uid, gid)
        changed += 1
    return changed


def action_scenario(name: str, argv: list[str]) -> int:
    """Ejecuta un escenario.

    Por defecto levanta su propia topología efímera (user namespace) y la desmonta al
    terminar. Con ``--attach`` usa los namespaces persistentes que dejó ``netlab lab up``
    (no crea ni borra nada; el escenario solo restablece reglas nft/sysctl de los nodos).
    """
    attach = "--attach" in argv
    argv = [a for a in argv if a != "--attach"]
    if not attach:
        setup_namespaces()
    try:
        from ..scenarios.runner import run_inside

        return run_inside(name, argv)
    finally:
        if not attach:
            teardown_namespaces()
        else:
            chown_outputs_to_owner(name)


def action_capture_probe() -> int:
    """Levanta la topología + puerto espejo, captura mientras hace ping y DNS, y
    verifica que el agente, tcpdump y el muestreador coinciden. Informa en JSON.
    """
    import json as _json
    import time
    from pathlib import Path

    from ..capture import mirror, sampler

    setup_namespaces()
    time.sleep(0.8)
    for cmd in mirror.setup_commands():
        subprocess.run(cmd, capture_output=True)

    sess = Path(config.RUNTIME_DIR) / "probe"
    sess.mkdir(parents=True, exist_ok=True)
    agent = subprocess.Popen(
        ["ip", "netns", "exec", config.LAB_BRIDGE, sys.executable, "-m", "netlab.capture.agent",
         "--iface", mirror.SPAN_IF, "--session", str(sess), "--duration", "4"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(0.8)
    subprocess.run(["ip", "netns", "exec", "lab-analyst", "ping", "-c", "4", "-i", "0.2", "-W", "1",
                    "192.168.50.20"], capture_output=True)
    agent.wait(timeout=12)

    live = (sess / "live.jsonl").read_text(encoding="utf-8").splitlines()
    protos: dict[str, int] = {}
    for ln in live:
        p = _json.loads(ln)["proto"]
        protos[p] = protos.get(p, 0) + 1

    # Cruce con tcpdump -r sobre el PCAP del agente.
    td = subprocess.run(["tcpdump", "-Z", "root", "-nr", str(sess / "capture.pcap")],
                        capture_output=True, text=True)
    tcpdump_lines = len([l for l in td.stdout.splitlines() if l.strip()])

    # Muestreador de componentes (solo lectura) en el servidor web.
    fdb = sampler.sample("bridge_fdb", netns=config.LAB_BRIDGE)
    arp = sampler.sample("arp", netns="lab-analyst")

    result = {
        "agent_frames": len(live),
        "icmp": protos.get("ICMP", 0),
        "tcpdump_frames": tcpdump_lines,
        "match": len(live) == tcpdump_lines,
        "fdb_ok": fdb.ok and "02:aa:00:00:00:14" in fdb.output,
        "arp_ok": arp.ok,
    }
    print(_json.dumps(result, ensure_ascii=False, indent=2))
    teardown_namespaces()
    return 0 if (result["icmp"] >= 8 and result["match"]) else 1


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        sys.stderr.write("uso: _inside <selftest|probe|scenario> [...]\n")
        return 2
    action = argv[0]
    if action == "selftest":
        return action_selftest()
    if action == "probe":
        return action_capture_probe()
    if action == "scenario":
        if len(argv) < 2:
            sys.stderr.write("uso: _inside scenario <nombre> [args]\n")
            return 2
        return action_scenario(argv[1], argv[2:])
    sys.stderr.write(f"acción desconocida: {action}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
