from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent
BIND_CONFIG = ROOT / "bind" / "named.conf.options"
NTP_CONFIG = ROOT / "ntp" / "ntp.conf"


def _normalized(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def main() -> int:
    bind_config = _normalized(BIND_CONFIG.read_text(encoding="utf-8"))
    ntp_config = _normalized(NTP_CONFIG.read_text(encoding="utf-8"))

    checks = (
        ("BIND restringe recursión a clientes de confianza",
         "allow-recursion { trusted_clients; };" in bind_config),
        ("BIND restringe caché a clientes de confianza",
         "allow-query-cache { trusted_clients; };" in bind_config),
        ("BIND restringe consultas a clientes de confianza",
         "allow-query { trusted_clients; };" in bind_config),
        ("BIND limita la tasa de respuestas",
         "responses-per-second 10;" in bind_config and "window 5;" in bind_config),
        ("BIND no permite recursión desde cualquier origen",
         re.search(r"allow-recursion\s*\{\s*any\s*;", bind_config) is None),
        ("NTP restringe consultas de control por defecto",
         "restrict default kod nomodify notrap nopeer noquery" in ntp_config),
        ("NTP restringe consultas de control IPv6 por defecto",
         "restrict -6 default kod nomodify notrap nopeer noquery" in ntp_config),
        ("NTP deshabilita monitor",
         "disable monitor" in ntp_config),
    )

    failed = False
    for label, passed in checks:
        print(f"[{'OK' if passed else 'FAIL'}] {label}")
        failed |= not passed

    named_checkconf = shutil.which("named-checkconf")
    if named_checkconf:
        result = subprocess.run(
            [named_checkconf, str(BIND_CONFIG)],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            print("[FAIL] Sintaxis de configuración BIND")
            if result.stderr:
                print(result.stderr.rstrip())
            failed = True
        else:
            print("[OK] Sintaxis de configuración BIND")
    else:
        print("[OMITIDO] named-checkconf no está instalado; no se validó la sintaxis BIND")

    print("Validación local; no se enviaron paquetes DNS/NTP.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
