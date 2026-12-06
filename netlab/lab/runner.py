"""Ayudantes de ejecución para el laboratorio: sudo, unshare y listados."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

PYTHON = sys.executable


def which(binary: str) -> str | None:
    return shutil.which(binary) or shutil.which(
        binary, path="/usr/sbin:/sbin:" + os.environ.get("PATH", "")
    )


def sudo_passwordless() -> bool:
    try:
        return subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=5).returncode == 0
    except Exception:  # noqa: BLE001
        return False


def rootless_available() -> bool:
    """¿Se puede crear un user+net namespace sin privilegios?"""
    if not which("unshare"):
        return False
    try:
        return subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=5).returncode == 0
    except Exception:  # noqa: BLE001
        return False


def run(cmd: list[str], check: bool = True, quiet: bool = False) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode and not quiet:
        sys.stderr.write(f"[netlab] falló: {' '.join(cmd)}\n{res.stderr}")
    if check and res.returncode:
        raise RuntimeError(f"comando falló ({res.returncode}): {' '.join(cmd)}")
    return res


def sudo(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return run(["sudo", "-n", *cmd], check=check)


def _rootless_argv(module: str, args: tuple[str, ...]) -> list[str]:
    return ["unshare", "-rnm", PYTHON, "-m", module, *args]


def _rootless_env(env: dict | None) -> dict:
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    from .. import config
    full_env.setdefault("PYTHONPATH", str(config.REPO_ROOT))
    return full_env


def rootless_python(module: str, *args: str, env: dict | None = None) -> int:
    """Ejecuta ``python -m <module> <args>`` dentro de un user+net+mount ns nuevo.

    Hereda stdio para que la salida del proceso interno llegue al usuario.
    """
    return subprocess.run(_rootless_argv(module, args), env=_rootless_env(env)).returncode


def rootless_python_capture(module: str, *args: str, env: dict | None = None,
                            timeout: float = 60.0) -> subprocess.CompletedProcess:
    """Como ``rootless_python`` pero captura stdout/stderr (para pruebas)."""
    return subprocess.run(_rootless_argv(module, args), env=_rootless_env(env),
                          capture_output=True, text=True, timeout=timeout)


def ip_netns_list() -> list[str]:
    ip = which("ip")
    if not ip:
        return []
    try:
        res = subprocess.run([ip, "netns", "list"], capture_output=True, text=True, timeout=5)
    except Exception:  # noqa: BLE001
        return []
    return [ln.split()[0] for ln in res.stdout.splitlines() if ln.strip()]
