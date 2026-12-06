"""Inventario de servicios por conexión y banner (Caso 3).

Se conecta a una lista de puertos del servidor del lab, captura el banner y
clasifica cada servicio con su riesgo (impacto × probabilidad) según la tabla
del informe. Solo contra IP/puertos del lab. Imprime el inventario en JSON.
"""
from __future__ import annotations

import argparse
import json
import socket
import sys

from .. import guard

# Clasificación didáctica (coincide con la matriz del informe, Caso 3).
RISK = {
    21: ("FTP vsftpd 2.3.4", "ninguno", 5, 5, "CRÍTICO: CVE y credenciales en claro"),
    23: ("Telnet", "ninguno", 4, 5, "ALTO: sesión en texto claro"),
    22: ("OpenSSH 9.6", "SSH", 1, 2, "BAJO"),
    25: ("SMTP Postfix", "STARTTLS?", 3, 3, "MEDIO"),
    80: ("Apache 2.4.49", "ninguno", 4, 4, "ALTO: CVE-2021-41773"),
    443: ("Apache 2.4.49 TLS", "TLS", 2, 2, "BAJO-MEDIO"),
    445: ("Samba 4.17", "firma SMB", 3, 3, "MEDIO"),
    3306: ("MySQL 8.0.32", "ninguno", 4, 3, "ALTO: expuesto en LAN"),
    8080: ("Tomcat 9.0.70", "ninguno", 4, 4, "ALTO: consola sin auth"),
    8443: ("Tomcat TLS", "TLS", 2, 2, "BAJO-MEDIO"),
}


def _probe(ip: str, port: int, timeout: float = 1.0) -> dict:
    guard.check_destination(ip)
    info = {"port": port, "open": False, "banner": ""}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((ip, port))
        info["open"] = True
        s.settimeout(0.5)
        try:
            data = s.recv(128)
            info["banner"] = data.decode("latin-1", "replace").strip()
        except OSError:
            pass
    except OSError:
        pass
    finally:
        s.close()
    if port in RISK:
        svc, enc, imp, prob, note = RISK[port]
        info.update(service=svc, cifrado=enc, impacto=imp, probabilidad=prob,
                    riesgo=imp * prob, nota=note)
    return info


def run(ip: str, ports: list[int]) -> dict:
    results = [_probe(ip, p) for p in ports]
    open_ports = [r["port"] for r in results if r["open"]]
    return {"host": ip, "open_ports": open_ports, "servicios": results}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.inventory")
    ap.add_argument("--host", default="192.168.50.20")
    ap.add_argument("--ports", default="21,22,23,25,80,443,445,3306,8080,8443")
    args = ap.parse_args(argv)
    ports = [int(x) for x in args.ports.split(",") if x.strip()]
    print(json.dumps(run(args.host, ports), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
