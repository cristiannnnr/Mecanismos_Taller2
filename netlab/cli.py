"""Interfaz de línea de comandos de netlab: ``python -m netlab <subcomando>``.

Cada subcomando se mantiene delgado: importa el módulo que hace el trabajo solo
cuando se invoca, para que ``doctor`` y ``pcap`` funcionen aunque falten
dependencias de otros modos.
"""
from __future__ import annotations

import argparse
import sys


def _cmd_doctor(args: argparse.Namespace) -> int:
    from . import doctor

    rep = doctor.run()
    print(doctor.format_report(rep, color=not args.no_color))
    return 0 if rep.worst().value != "FAIL" else 1


def _cmd_pcap(args: argparse.Namespace) -> int:
    from .net import pcap_info

    return pcap_info.main(args.action, args.path)


def _cmd_replay(args: argparse.Namespace) -> int:
    from .core import replay

    return replay.main(
        target=args.target, speed=args.speed, display_filter=args.filter,
        detect=args.detect, limit=args.limit,
    )


def _cmd_ui(args: argparse.Namespace) -> int:
    from .ui import server

    return server.main(replay_target=args.replay, speed=args.speed, follow_all=args.follow_all)


def _cmd_lab(args: argparse.Namespace) -> int:
    from .lab import labctl

    return labctl.main(args.action)


def _cmd_run(args: argparse.Namespace) -> int:
    from .scenarios import runner

    return runner.main(
        target=args.target, ui=args.ui, wireshark=args.wireshark, tshark=args.tshark,
        tcpdump=args.tcpdump, ml=args.ml, variant=args.variant, quick=args.quick,
        time_scale=args.time_scale, only=args.only, persistent=args.persistent,
        protocol=args.protocol,
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netlab",
        description="Laboratorio de evaluación en tiempo real — Taller 2 (UDFJDC).",
    )
    p.add_argument("--no-color", action="store_true", help="salida sin colores ANSI")
    sub = p.add_subparsers(dest="command", required=True)

    pd = sub.add_parser("doctor", help="diagnóstico del entorno")
    pd.set_defaults(func=_cmd_doctor)

    pp = sub.add_parser("pcap", help="inspeccionar una PCAP (info, conteos, SHA-256)")
    pp.add_argument("action", choices=["info", "count", "hash"], help="qué mostrar")
    pp.add_argument("path", help="ruta a la PCAP")
    pp.set_defaults(func=_cmd_pcap)

    pr = sub.add_parser("replay", help="reproducir una PCAP por el bus de eventos (sin privilegios)")
    pr.add_argument("target", help="casoN o ruta a una PCAP")
    pr.add_argument("--speed", type=float, default=1.0, help="factor de velocidad (1..50)")
    pr.add_argument("--filter", default="", help="filtro de visualización tipo Wireshark")
    pr.add_argument("--detect", action="store_true", help="aplicar detectores y mostrar alertas")
    pr.add_argument("--limit", type=int, default=0, help="máximo de paquetes (0 = todos)")
    pr.set_defaults(func=_cmd_replay)

    pu = sub.add_parser("ui", help="panel web en 127.0.0.1:8765")
    pu.add_argument("--replay", default=None, help="casoN o PCAP para alimentar el panel")
    pu.add_argument("--speed", type=float, default=1.0)
    pu.add_argument("--follow-all", action="store_true",
                    help="sigue el caso activo escrito por 'netlab run all --ui'")
    pu.set_defaults(func=_cmd_ui)

    pl = sub.add_parser(
        "lab", help="gestionar el laboratorio persistente de namespaces (up/down piden sudo)")
    pl.add_argument("action", choices=["up", "down", "status", "selftest", "panic",
                                       "wireshark", "tshark", "tcpdump"],
                    help="up/down: crear/desmontar; status: diagnóstico; selftest: prueba sin sudo; "
                         "wireshark/tshark/tcpdump: ver en vivo el puerto espejo del lab")
    pl.set_defaults(func=_cmd_lab)

    prun = sub.add_parser("run", help="ejecutar un caso o 'all' de punta a punta")
    prun.add_argument("target", help="casoN, parte2 o all")
    prun.add_argument("--ui", action="store_true", help="abrir el panel web")
    prun.add_argument("--wireshark", action="store_true",
                      help="abre Wireshark con el tráfico del caso (en vivo si tu usuario está en el "
                           "grupo 'wireshark'; si no, abre el PCAP al terminar)")
    prun.add_argument("--tshark", action="store_true", help="resumen de paquetes en vivo con tshark")
    prun.add_argument("--tcpdump", action="store_true", help="paquetes en vivo como texto con tcpdump")
    prun.add_argument("--persistent", action="store_true",
                      help="corre el caso dentro del laboratorio persistente ('lab up'), con sudo")
    prun.add_argument("--ml", action="store_true", help="activar el extractor ML (Caso 4) en vivo")
    prun.add_argument("--variant", default=None, help="variante del escenario (p. ej. timeout, vulnerable)")
    prun.add_argument("--protocol", choices=["dns", "ntp", "both"], default="both",
                      help="tráfico de caso6: solo DNS, solo NTP o ambos (predeterminado)")
    prun.add_argument("--quick", action="store_true", help="tiempos reducidos para demo rápida")
    prun.add_argument("--time-scale", type=float, default=1.0, help="factor de escala temporal")
    prun.add_argument("--only", default=None, help="con 'all': lista de casos separados por coma")
    prun.set_defaults(func=_cmd_run)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n[netlab] interrumpido por el usuario", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
