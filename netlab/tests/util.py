"""Utilidades para las pruebas: marca y omisión de pruebas de laboratorio."""
from __future__ import annotations

import os
import shutil
import subprocess
import unittest

from .. import config


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def lab_is_up() -> bool:
    if not shutil.which("ip") and not os.path.exists("/usr/sbin/ip"):
        return False
    try:
        r = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True, timeout=5)
    except Exception:  # noqa: BLE001
        return False
    return any(ln.strip().startswith(config.LAB_NS_PREFIX) for ln in r.stdout.splitlines())


def require_lab(test):
    """Decorador: omite la prueba si no hay laboratorio disponible (no root)."""
    reason = "prueba 'lab': requiere root y el laboratorio de namespaces levantado"
    return unittest.skipUnless(is_root() or lab_is_up(), reason)(test)


def evidence_available(case: str) -> bool:
    return (config.EVIDENCIAS / config.GOLDEN[case]["pcap"]).exists()
