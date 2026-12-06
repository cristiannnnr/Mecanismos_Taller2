"""Configuración compartida de netlab: topología, rutas y límites de seguridad.

Un único lugar define la red del laboratorio, las direcciones y MAC de cada
nodo, y los topes de seguridad. Todo el resto del paquete importa de aquí para
no repetir constantes ni direcciones mágicas.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

# ── Rutas del repositorio ─────────────────────────────────────────────────────
# config.py vive en <repo>/netlab/config.py, así que el repo es el abuelo.
REPO_ROOT = Path(__file__).resolve().parent.parent
EVIDENCIAS = REPO_ROOT / "evidencias"            # NO modificar (ya indexada)
EVIDENCIAS_VIVO = REPO_ROOT / "evidencias_vivo"  # salidas nuevas van aquí
DOCS_CASOS = REPO_ROOT / "docs" / "casos"
NETLAB_PKG = Path(__file__).resolve().parent
FILTERS_YAML = NETLAB_PKG / "filters.yaml"
WIRESHARK_PROFILES = NETLAB_PKG / "wireshark" / "profiles"

# Directorio de trabajo en runtime (sockets, FIFO, PID, PCAP temporales).
RUNTIME_DIR = REPO_ROOT / ".netlab_run"


# ── Red del laboratorio ───────────────────────────────────────────────────────
LAB_SUBNET = ipaddress.ip_network("192.168.50.0/24")
# Rango de orígenes "falsificados" que solo existe dentro del lab (Casos 1, 6).
LAB_SPOOF_SUBNET = ipaddress.ip_network("10.0.0.0/16")
LAB_NS_PREFIX = "lab-"
LAB_BRIDGE = "lab-sw"
LAB_BRIDGE_IF = "br0"


@dataclass(frozen=True)
class Node:
    """Un nodo del laboratorio: namespace, IP, MAC y papel en los casos."""

    name: str          # nombre del namespace, p. ej. "lab-web"
    ip: str            # dirección IPv4 dentro de LAB_SUBNET
    mac: str           # MAC administrada localmente (02:...)
    role: str          # descripción corta del papel

    @property
    def short(self) -> str:
        """Nombre sin el prefijo lab-, p. ej. "web"."""
        return self.name[len(LAB_NS_PREFIX):] if self.name.startswith(LAB_NS_PREFIX) else self.name

    @property
    def veth_host(self) -> str:
        """Extremo del veth en el lado del puente (namespace raíz efímero)."""
        return f"v-{self.short}"

    @property
    def veth_ns(self) -> str:
        """Extremo del veth dentro del namespace del nodo."""
        return f"{self.short}0"


# MAC: 02:aa:00:00:00:<último octeto de la IP en hex>. 02: = administrada local.
def _mac_for(last_octet: int) -> str:
    return f"02:aa:00:00:00:{last_octet:02x}"


NODES: dict[str, Node] = {
    "gw": Node("lab-gw", "192.168.50.1", _mac_for(1), "Gateway de laboratorio (no reenvía a Internet)"),
    "analyst": Node("lab-analyst", "192.168.50.10", _mac_for(10), "Equipo analista (Wireshark, consultas, sesiones)"),
    "web": Node("lab-web", "192.168.50.20", _mac_for(20), "Servidor web/pruebas (destino de SYN flood, ICMP, escaneo)"),
    "xmpp": Node("lab-xmpp", "192.168.50.30", _mac_for(30), "Servidor de mensajería XMPP (Caso 10)"),
    "dns": Node("lab-dns", "192.168.50.53", _mac_for(53), "Resolver DNS de laboratorio (Casos 2 y 6)"),
    "gen": Node("lab-gen", "192.168.50.100", _mac_for(100), "Host no inventariado (origen de ICMP y escaneo)"),
}

PREFIXLEN = LAB_SUBNET.prefixlen  # 24


def node(short: str) -> Node:
    """Devuelve el nodo por su nombre corto ("web") o largo ("lab-web")."""
    key = short[len(LAB_NS_PREFIX):] if short.startswith(LAB_NS_PREFIX) else short
    return NODES[key]


def all_namespaces() -> list[str]:
    return [n.name for n in NODES.values()]


# ── Límites de seguridad (guard) ──────────────────────────────────────────────
@dataclass(frozen=True)
class SafetyLimits:
    """Topes duros que ninguna herramienta del lab puede superar."""

    max_pps: int = 2500            # paquetes por segundo por generador
    max_packets: int = 2_000_000   # total de paquetes por ejecución
    max_bytes: int = 2_000_000_000  # total de bytes por ejecución
    max_duration_s: float = 120.0  # duración máxima de un generador
    sniffer_max_pps: int = 2500    # tope de diseño del sniffer en Python


LIMITS = SafetyLimits()


# ── Panel / captura ───────────────────────────────────────────────────────────
UI_HOST = "127.0.0.1"
UI_PORT = 8765
CAPTURE_SOCKET = RUNTIME_DIR / "capture.sock"
CAPTURE_FIFO = RUNTIME_DIR / "capture.fifo"
PARTE2_PORTS = (8000, 5500)


# ── Puntos de datos de oro (de las PCAP ya verificadas) ───────────────────────
# Estos valores están verificados en Informe_Taller2_Seguridad_v2.md y en
# INFORME_EJECUCION_PASO_A_PASO.md. Los detectores y las pruebas los usan como
# referencia ("golden") para confirmar que el análisis en vivo es correcto.
GOLDEN: dict[str, dict] = {
    "caso1": {
        "pcap": "caso1_synflood_lab.pcap",
        "syn": 3847, "synack": 42, "ack": 0, "unique_src": 3752,
        "sha256": "a28678760a655d13945d1588ac033784193b2fca43c886bf448af85eb6d31950",
    },
    "caso2": {
        "pcap": "caso2_dnstunnel_lab.pcap",
        "queries": 847, "txt": 847, "base_domain": "exfil-test.lab.internal",
        "label_len_min": 36, "label_len_max": 38, "entropy_mean": 4.35,
        "distinct_labels": 256,
    },
    "caso5": {
        "pcap": "caso5_tcpreset_lab.pcap",
        "syn": 234, "synack": 234, "ack": 234, "rst": 234, "fin": 0,
        "rst_src": "192.168.50.1", "rst_mac": "02:aa:00:00:00:01",
        "delay_min": 28.01, "delay_max": 30.00, "seq_ok": 234,
    },
    "caso7": {
        "pcap": "caso7_icmp_lab.pcap",
        "echo_req": 3375, "echo_rep": 0, "payload": 1472, "entropy_per_pkt": 0.0,
        "src": "192.168.50.100", "dst": "192.168.50.20",
    },
    "caso8": {
        "pcap": "caso8_portscan_lab.pcap",
        "syn": 65535, "synack": 7, "rst": 65528,
        "open_ports": [21, 22, 80, 443, 3306, 8080, 8443],
    },
}


def ensure_runtime_dirs() -> None:
    """Crea los directorios de runtime y de evidencias en vivo si faltan."""
    RUNTIME_DIR.mkdir(exist_ok=True)
    EVIDENCIAS_VIVO.mkdir(exist_ok=True)
    DOCS_CASOS.mkdir(parents=True, exist_ok=True)


# Orden sugerido de ejecución de los casos (del plan).
CASE_ORDER = ["caso7", "caso3", "caso8", "caso1", "caso5", "caso2", "caso6", "caso4", "caso9", "caso10"]
ALL_TARGETS = CASE_ORDER + ["parte2"]
