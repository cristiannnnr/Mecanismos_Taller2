"""Orquestación de ``netlab run``.

Fuera del lab, ``main`` decide el modo (rootless por defecto) y, si se pide el
panel, lo levanta en el namespace raíz mientras el escenario corre dentro del
lab. Dentro del lab, ``run_inside`` instancia el escenario y lo ejecuta.
"""
from __future__ import annotations

import argparse
import sys

from .. import config
from ..lab import runner as labrunner

# Registro de escenarios: se puebla con import perezoso para no cargar todo.
_SCENARIOS: dict[str, str] = {
    "caso7": "netlab.scenarios.caso7:Caso7Icmp",
    "caso3": "netlab.scenarios.caso3:Caso3Servicios",
    "caso8": "netlab.scenarios.caso8:Caso8PortScan",
    "caso1": "netlab.scenarios.caso1:Caso1SynFlood",
    "caso5": "netlab.scenarios.caso5:Caso5TcpReset",
    "caso2": "netlab.scenarios.caso2:Caso2DnsTunnel",
    "caso6": "netlab.scenarios.caso6:Caso6UdpReflex",
    "caso4": "netlab.scenarios.caso4:Caso4Anomalias",
    "caso9": "netlab.scenarios.caso9:Caso9Siem",
    "caso10": "netlab.scenarios.caso10:Caso10Xmpp",
    "parte2": "netlab.scenarios.parte2:Parte2Tracking",
}


def _load_scenario(name: str):
    if name not in _SCENARIOS:
        raise KeyError(f"escenario desconocido: {name}. Opciones: {', '.join(_SCENARIOS)}")
    module_path, cls_name = _SCENARIOS[name].split(":")
    mod = __import__(module_path, fromlist=[cls_name])
    return getattr(mod, cls_name)


def available() -> list[str]:
    return list(_SCENARIOS)


# ── Dentro del lab ─────────────────────────────────────────────────────────────
def run_inside(name: str, argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog=f"netlab-inside {name}")
    ap.add_argument("--variant", default=None)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--time-scale", type=float, default=1.0)
    ap.add_argument("--ml", action="store_true")
    ap.add_argument("--protocol", choices=["dns", "ntp", "both"], default="both")
    args = ap.parse_args(argv)
    cls = _load_scenario(name)
    if name == "caso6":
        scenario = cls(variant=args.variant, quick=args.quick, time_scale=args.time_scale,
                       ml=args.ml, protocol=args.protocol)
    else:
        if args.protocol != "both":
            ap.error("--protocol solo se aplica a caso6")
        scenario = cls(variant=args.variant, quick=args.quick, time_scale=args.time_scale, ml=args.ml)
    return scenario.run()


# ── Fuera del lab (CLI) ─────────────────────────────────────────────────────────
def _inner_args(variant, quick, time_scale, ml, protocol: str = "both") -> list[str]:
    a: list[str] = []
    if variant:
        a += ["--variant", variant]
    if quick:
        a += ["--quick"]
    if time_scale and time_scale != 1.0:
        a += ["--time-scale", str(time_scale)]
    if ml:
        a += ["--ml"]
    if protocol != "both":
        a += ["--protocol", protocol]
    return a


def _persistent_command(inner: list[str]) -> list[str] | None:
    """Comando (como root real) que ejecuta el escenario sobre el lab persistente.

    Pide permisos con el mismo flujo de ``lab up`` (sudo interactivo si hace falta) y
    devuelve ``None`` si el lab no está arriba o no se obtuvieron permisos.
    """
    import os

    from ..lab import labctl

    expected = set(labctl.expected_namespaces())
    if not expected.issubset(set(labrunner.ip_netns_list())):
        print("[netlab] el laboratorio persistente no está arriba (o está incompleto).")
        print("         Primero:  bin/netlab lab up")
        return None
    prefix = labctl.acquire_privileges()
    if prefix is None:
        return None
    uid, gid = os.getuid(), os.getgid()
    return [*prefix, "env", f"PYTHONPATH={config.REPO_ROOT}", "PYTHONDONTWRITEBYTECODE=1",
            f"NETLAB_OWNER={uid}:{gid}", sys.executable, "-m", "netlab.lab._inside",
            *inner, "--attach"]


def _start_viewers(target, wireshark, tshark, tcpdump, persistent):
    """Lanza los visores externos pedidos. Devuelve la lista de ``LiveViewer`` activos.

    Rootless: el visor lee el PCAP que el agente va escribiendo (sin sudo). Persistente:
    el tráfico lo ve ``netlab lab wireshark|tshark|tcpdump`` en otra terminal, que mira
    el puerto espejo directamente (esa vía no pasa por un archivo).
    """
    from ..capture import live_view
    from ..scenarios.session import Session

    kinds = [k for k, on in (("tcpdump", tcpdump), ("tshark", tshark), ("wireshark", wireshark)) if on]
    if not kinds:
        return []
    if persistent:
        print("[netlab] con --persistent, mira el tráfico en otra terminal con:")
        for k in kinds:
            print(f"           bin/netlab lab {k}")
        return []

    session = Session(target)
    session.reset()  # evita enganchar el PCAP de una ejecución anterior
    viewers = []
    for k in kinds:
        spec = live_view.plan_viewer(k, final_pcap=session.pcap)
        for m in spec.messages:
            print(f"[netlab] {k}: {m}")
        if not spec.argv:
            continue
        lv = live_view.LiveViewer(spec, session.pcap,
                                  log_path=config.RUNTIME_DIR / f"{k}_{target}.log")
        lv.start()
        if spec.live:
            print(f"[netlab] {k} en vivo sobre {target}: "
                  f"{'ventana de Wireshark' if spec.gui else 'salida en esta terminal'}")
        viewers.append(lv)
    return viewers


def _stop_viewers(viewers) -> None:
    for lv in viewers:
        lv.stop()
        lv.open_final()


def _run_one(target, ui, wireshark, tshark, tcpdump, ml, variant, quick, time_scale,
             persistent=False, protocol="both") -> int:
    if target not in _SCENARIOS:
        sys.exit(f"objetivo desconocido: {target}. Opciones: {', '.join(_SCENARIOS)}, all")

    selected_protocol = protocol if target == "caso6" else "both"
    inner = ["scenario", target, *_inner_args(variant, quick, time_scale, ml, selected_protocol)]

    if persistent:
        scenario_cmd = _persistent_command(inner)
        if scenario_cmd is None:
            return 2
    else:
        if not labrunner.rootless_available():
            print("[netlab] este sistema no permite user namespaces sin privilegios.")
            print("         Usa 'bin/netlab lab up' (modo persistente, pide sudo) y luego")
            print("         'bin/netlab run casoN --persistent'. Consulta 'bin/netlab doctor'.")
            return 2
        scenario_cmd = labrunner._rootless_argv("netlab.lab._inside", tuple(inner))

    viewers = _start_viewers(target, wireshark, tshark, tcpdump, persistent)
    try:
        if ui:
            import os

            from ..ui import server

            env = labrunner._rootless_env(None)
            os.environ.update({"PYTHONPATH": env.get("PYTHONPATH", "")})
            print(f"[netlab] ejecutando {target} con panel. Abre http://{config.UI_HOST}:{config.UI_PORT}")
            return server.main(tail_case=target, scenario_cmd=scenario_cmd)
        if persistent:
            import subprocess
            return subprocess.call(scenario_cmd)
        return labrunner.rootless_python("netlab.lab._inside", *inner)
    finally:
        _stop_viewers(viewers)


def _run_all_with_ui(cases, wireshark, tshark, tcpdump, ml, variant, quick, time_scale,
                     protocol="both") -> int:
    """``netlab run all --ui``: un panel, un recorrido por varios escenarios.

    Levanta el panel una sola vez en modo ``--follow-all`` (subproceso aparte,
    namespace raíz) y, en este mismo proceso, ejecuta cada escenario rootless en
    secuencia, escribiendo antes de cada uno el puntero de "caso activo"
    (``.netlab_run/active_case.txt``) que el panel sigue para saber a qué sesión
    engancharse y cuándo reiniciar su estado.
    """
    import os
    import subprocess
    import time as _time

    config.ensure_runtime_dirs()
    valid = [c.strip() for c in cases if c.strip() in _SCENARIOS]
    for c in cases:
        c = c.strip()
        if c and c not in _SCENARIOS:
            print(f"[netlab] omito '{c}' (sin escenario)")
    if not valid:
        print("[netlab] no hay casos válidos para ejecutar")
        return 2

    active_path = config.RUNTIME_DIR / "active_case.txt"
    active_path.write_text(valid[0], encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(config.REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    panel = subprocess.Popen([sys.executable, "-m", "netlab", "ui", "--follow-all"], env=env)
    print(f"[netlab] panel en http://{config.UI_HOST}:{config.UI_PORT} — "
          f"recorrido de {len(valid)} casos: {', '.join(valid)}")

    rc = 0
    try:
        for c in valid:
            active_path.write_text(c, encoding="utf-8")
            print(f"\n===== {c} =====")
            selected_protocol = protocol if c == "caso6" else "both"
            inner = ["scenario", c,
                     *_inner_args(variant, quick, time_scale, ml, selected_protocol)]
            viewers = _start_viewers(c, wireshark, tshark, tcpdump, persistent=False)
            try:
                rc |= labrunner.rootless_python("netlab.lab._inside", *inner)
            finally:
                _stop_viewers(viewers)
            _time.sleep(1.5)  # deja ver el resultado final de este caso antes de pasar al siguiente
        active_path.write_text("", encoding="utf-8")
        print(f"\n[netlab] recorrido completo de los {len(valid)} casos. "
              f"Panel abierto en http://{config.UI_HOST}:{config.UI_PORT}; Ctrl-C aquí lo cierra.")
        panel.wait()
    except KeyboardInterrupt:
        print("\n[netlab] interrumpido por el usuario")
    finally:
        if panel.poll() is None:
            panel.terminate()
            try:
                panel.wait(timeout=5)
            except subprocess.TimeoutExpired:
                panel.kill()
    return rc


def main(target: str, ui: bool = False, wireshark: bool = False, tshark: bool = False,
         tcpdump: bool = False, ml: bool = False, variant: str | None = None, quick: bool = False,
         time_scale: float = 1.0, only: str | None = None, persistent: bool = False,
         protocol: str = "both") -> int:
    config.ensure_runtime_dirs()
    if protocol != "both" and target not in ("caso6", "all"):
        print("[netlab] --protocol solo se aplica a caso6 (o a all para incluir caso6).")
        return 2
    if target == "all":
        cases = only.split(",") if only else config.ALL_TARGETS
        if ui and not persistent:
            return _run_all_with_ui(
                cases, wireshark, tshark, tcpdump, ml, variant, quick, time_scale, protocol
            )
        rc = 0
        for c in cases:
            c = c.strip()
            if c not in _SCENARIOS:
                print(f"[netlab] omito '{c}' (sin escenario)")
                continue
            print(f"\n===== {c} =====")
            rc |= _run_one(c, False, wireshark, tshark, tcpdump, ml, variant, quick, time_scale,
                           persistent=persistent, protocol=protocol)
        return rc
    return _run_one(target, ui, wireshark, tshark, tcpdump, ml, variant, quick, time_scale,
                    persistent=persistent, protocol=protocol)
