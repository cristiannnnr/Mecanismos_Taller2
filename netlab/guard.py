"""guard — barandas de seguridad que ninguna herramienta del lab puede saltarse.

Todo generador, escáner o inyector pasa por aquí antes de emitir un paquete.
El guard hace cumplir estas reglas:

* Los destinos solo pueden estar dentro de 192.168.50.0/24 (la red del lab).
* Los orígenes pueden ser de 192.168.50.0/24 o del rango de "falsificación"
  10.0.0.0/16, que solo existe dentro del lab (Casos 1 y 6). Nunca IP públicas.
* Jamás una IP pública, multicast, ni 127.0.0.1 fuera de un contexto de lab.
* Las tasas (pps), la duración y los totales de paquetes/bytes tienen topes.
* Las operaciones que tocan la red cruda deben ejecutarse dentro de un
  namespace ``lab-*`` (salvo que se marque explícitamente un contexto loopback
  autorizado, como la vista de la Parte II sobre ``lo``).

Un ``GuardViolation`` detiene la operación. Existe también un interruptor de
pánico basado en un archivo centinela que, si está presente, bloquea todo.
"""
from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass

from . import config


class GuardViolation(RuntimeError):
    """Se lanza cuando una operación viola una regla de seguridad del lab."""


_PANIC_SENTINEL = config.RUNTIME_DIR / "PANIC"


# ── Interruptor de pánico ─────────────────────────────────────────────────────
def panic_engaged() -> bool:
    return _PANIC_SENTINEL.exists()


def engage_panic(reason: str = "manual") -> None:
    config.RUNTIME_DIR.mkdir(exist_ok=True)
    _PANIC_SENTINEL.write_text(f"panic: {reason}\n", encoding="utf-8")


def clear_panic() -> None:
    try:
        _PANIC_SENTINEL.unlink()
    except FileNotFoundError:
        pass


# ── Comprobaciones de direcciones ─────────────────────────────────────────────
def _addr(ip: str) -> ipaddress.IPv4Address:
    try:
        return ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError as exc:
        raise GuardViolation(f"Dirección IPv4 inválida: {ip!r}") from exc


def check_destination(ip: str) -> None:
    """El destino debe estar dentro de la red del laboratorio."""
    if panic_engaged():
        raise GuardViolation("Interruptor de pánico activo; toda emisión está bloqueada")
    addr = _addr(ip)
    if addr not in config.LAB_SUBNET:
        raise GuardViolation(
            f"Destino {ip} fuera de la red del laboratorio {config.LAB_SUBNET}. "
            "Solo se permite tráfico dentro del lab aislado."
        )


def check_source(ip: str) -> None:
    """El origen debe ser del lab o del rango de falsificación interno."""
    addr = _addr(ip)
    if addr in config.LAB_SUBNET or addr in config.LAB_SPOOF_SUBNET:
        return
    raise GuardViolation(
        f"Origen {ip} no permitido. Solo {config.LAB_SUBNET} o el rango de "
        f"falsificación interno {config.LAB_SPOOF_SUBNET} (que solo existe dentro del lab)."
    )


def check_flow(src: str, dst: str) -> None:
    check_destination(dst)
    check_source(src)


# ── Comprobaciones de tasa / volumen ──────────────────────────────────────────
def check_rate(pps: float) -> None:
    if pps <= 0:
        raise GuardViolation(f"pps debe ser positivo, no {pps}")
    if pps > config.LIMITS.max_pps:
        raise GuardViolation(
            f"Tasa {pps:.0f} pps supera el tope de seguridad {config.LIMITS.max_pps} pps"
        )


def check_duration(seconds: float) -> None:
    if seconds <= 0:
        raise GuardViolation(f"La duración debe ser positiva, no {seconds}")
    if seconds > config.LIMITS.max_duration_s:
        raise GuardViolation(
            f"Duración {seconds:.1f}s supera el tope {config.LIMITS.max_duration_s:.0f}s"
        )


def check_budget(packets: int, bytes_total: int) -> None:
    if packets > config.LIMITS.max_packets:
        raise GuardViolation(
            f"Presupuesto de {packets} paquetes supera el tope {config.LIMITS.max_packets}"
        )
    if bytes_total > config.LIMITS.max_bytes:
        raise GuardViolation(
            f"Presupuesto de {bytes_total} bytes supera el tope {config.LIMITS.max_bytes}"
        )


# ── Contexto de namespace ─────────────────────────────────────────────────────
def current_netns_name() -> str | None:
    """Devuelve el nombre del namespace de red actual si se puede determinar.

    Se apoya en ``/run/netns``: ``ip netns exec`` hace *bind mount* del archivo
    del namespace ahí y lo expone vía ``/proc/self/ns/net``. Comparamos el
    inodo del namespace actual con los de ``/run/netns/lab-*``.
    """
    try:
        my = os.stat("/proc/self/ns/net")
    except OSError:
        return None
    run_netns = "/run/netns"
    try:
        entries = os.listdir(run_netns)
    except OSError:
        return None
    for name in entries:
        try:
            st = os.stat(os.path.join(run_netns, name))
        except OSError:
            continue
        if (st.st_dev, st.st_ino) == (my.st_dev, my.st_ino):
            return name
    return None


def in_lab_namespace() -> bool:
    name = current_netns_name()
    return bool(name and name.startswith(config.LAB_NS_PREFIX))


def require_lab_namespace(operation: str) -> None:
    """Exige que la operación corra dentro de un namespace ``lab-*``.

    Protege contra emitir tráfico crudo en el namespace raíz (donde están las
    NIC físicas y Docker). Si no se puede determinar el namespace, se exige una
    anulación explícita vía la variable de entorno NETLAB_ALLOW_ROOTNS=1, que
    solo debería usarse en pruebas controladas.
    """
    if panic_engaged():
        raise GuardViolation("Interruptor de pánico activo")
    if in_lab_namespace():
        return
    if os.environ.get("NETLAB_ALLOW_ROOTNS") == "1":
        return
    name = current_netns_name()
    raise GuardViolation(
        f"La operación {operation!r} debe ejecutarse dentro de un namespace "
        f"lab-* (actual: {name or 'desconocido/raíz'}). Usa 'ip netns exec lab-...' "
        "o levanta el lab con 'netlab lab up'."
    )


# ── Presupuesto con seguimiento en vivo ───────────────────────────────────────
@dataclass
class Budget:
    """Lleva la cuenta de paquetes/bytes/tiempo y aborta si se pasa del tope."""

    pps: float
    duration_s: float
    sent_packets: int = 0
    sent_bytes: int = 0

    def __post_init__(self) -> None:
        check_rate(self.pps)
        check_duration(self.duration_s)
        self._max_packets = min(
            config.LIMITS.max_packets, int(self.pps * self.duration_s) + 1
        )

    @property
    def interval(self) -> float:
        """Segundos entre paquetes para respetar la tasa objetivo."""
        return 1.0 / self.pps

    def account(self, nbytes: int) -> None:
        self.sent_packets += 1
        self.sent_bytes += nbytes
        if self.sent_packets > self._max_packets:
            raise GuardViolation(
                f"Se alcanzó el presupuesto de paquetes ({self._max_packets}); se detiene la emisión"
            )
        check_budget(self.sent_packets, self.sent_bytes)


def loopback_context_ok(host: str) -> None:
    """Autoriza el uso de 127.0.0.1 solo para vistas declaradas (Parte II).

    No emite tráfico crudo; solo valida que el host objetivo es loopback.
    """
    addr = _addr(host) if host not in ("localhost",) else ipaddress.IPv4Address("127.0.0.1")
    if not addr.is_loopback:
        raise GuardViolation(f"Se esperaba loopback para esta vista, no {host}")
