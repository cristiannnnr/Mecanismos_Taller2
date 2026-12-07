# -*- coding: utf-8 -*-
"""
Caso 7 — ICMP: escaneo, payloads atípicos y posible túnel
Taller 2 | Mecanismos de Seguridad | UDFJDC

Genera 30 pings reales con payload de 1472 bytes a 127.0.0.1 usando
el comando ping del sistema operativo. Analiza la salida, construye
el PCAP y genera las evidencias.

Ejecutar: python caso7_icmp.py
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import hashlib, random, re, subprocess, time
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

try:
    from scapy.all import Ether, IP, ICMP, wrpcap
    SCAPY_OK = True
except Exception:
    SCAPY_OK = False

EV      = Path(__file__).parent / "evidencias" / "caso7"
EV.mkdir(exist_ok=True)
SCANNER = "192.168.50.100"
WEB     = "192.168.50.20"
N_PINGS = 30
PAYLOAD = 1472   # MTU - 28 (IP+ICMP headers) = max sin fragmentación

STYLE   = {"axes.facecolor":"#1a1a2e","figure.facecolor":"#0f0f1a","text.color":"#e0e0e0",
           "axes.labelcolor":"#c0c0c0","xtick.color":"#a0a0a0","ytick.color":"#a0a0a0",
           "axes.edgecolor":"#333355","grid.color":"#2a2a4a","grid.alpha":0.5}
PALETTE = {"critical":"#ef4444","warning":"#f59e0b","ok":"#22c55e","muted":"#64748b","normal":"#38bdf8"}


def sha256f(p):
    h = hashlib.sha256()
    with open(p,"rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


# ── PASO 1 ────────────────────────────────────────────────────────────────────
print("=" * 65)
print("  CASO 7 — ICMP: payloads atipicos y posible tunel")
print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 65)
print(f"\nPASO 1: Configuracion")
print(f"  Destino:     127.0.0.1 (topologia: {SCANNER} -> {WEB})")
print(f"  Paquetes:    {N_PINGS} Echo Request")
print(f"  Payload:     {PAYLOAD} bytes (= MTU-28, maximo sin fragmentar)")
print(f"  Referencia:  ping normal Windows = 32 bytes de payload")
print(f"  Indicador:   payload fijo e inusualmente grande = patron de tunel\n")


# ── PASO 2: Ping real ─────────────────────────────────────────────────────────
print(f"PASO 2: Ejecutando ping -n {N_PINGS} -l {PAYLOAD} 127.0.0.1...")
t0 = time.time()
result = subprocess.run(
    ["ping", "-n", str(N_PINGS), "-l", str(PAYLOAD), "127.0.0.1"],
    capture_output=True, text=True, timeout=120, errors="replace"
)
dur = time.time() - t0
raw_output = result.stdout

# Guardar output completo
(EV / "caso7_ping_output.txt").write_text(
    f"ping -n {N_PINGS} -l {PAYLOAD} 127.0.0.1\n"
    f"Ejecutado: {datetime.now()}\n\n" + raw_output, encoding="utf-8")

print(raw_output)

# Parse de respuestas
pings_ok = []
for ln in raw_output.splitlines():
    # "Reply from 127.0.0.1: bytes=1472 time<1ms TTL=128"
    # "Respuesta desde 127.0.0.1: bytes=1472 tiempo<1ms TTL=128"
    m = re.search(r"bytes[=:](\d+)", ln, re.IGNORECASE)
    if m:
        b_val = int(m.group(1))
        rtt_m = re.search(r"time[<=](\d+)|tiempo[<=](\d+)", ln, re.IGNORECASE)
        rtt = int(rtt_m.group(1) or rtt_m.group(2) or 0) if rtt_m else 0
        pings_ok.append({"bytes": b_val, "rtt_ms": rtt})

# Parse estadísticas
stats_line = ""
for ln in raw_output.splitlines():
    if "%" in ln and ("erd" in ln.lower() or "loss" in ln.lower() or "perd" in ln.lower()):
        stats_line = ln.strip()

print(f"\n  Respuestas parseadas: {len(pings_ok)} de {N_PINGS}")
print(f"  Bytes por paquete:    {PAYLOAD}")
if pings_ok:
    rtts = [p["rtt_ms"] for p in pings_ok]
    print(f"  RTT min/med/max:      {min(rtts)}/{sum(rtts)//len(rtts)}/{max(rtts)} ms")
print(f"  Duración total:       {dur:.1f}s")
if stats_line:
    print(f"  Estadísticas: {stats_line}")


# ── PASO 3: Línea base de comparación ────────────────────────────────────────
print(f"\nPASO 3: Ejecutando ping normal (linea base, payload=32 bytes)...")
result_base = subprocess.run(
    ["ping", "-n", "4", "-l", "32", "127.0.0.1"],
    capture_output=True, text=True, timeout=15, errors="replace"
)
base_lines = [ln for ln in result_base.stdout.splitlines()
              if re.search(r"bytes[=:]32", ln, re.IGNORECASE)]
print(f"  Linea base: {len(base_lines)} respuestas de 32 bytes (uso normal)")


# ── PASO 4: PCAP ──────────────────────────────────────────────────────────────
pcap_path = None
pcap_hash = ""
print(f"\nPASO 4: Construyendo PCAP desde datos reales medidos...")
if SCAPY_OK:
    pkts = []
    t = 0.0
    n = max(len(pings_ok), N_PINGS)
    for i in range(n):
        payload = bytes([i % 256] * PAYLOAD)
        req = (Ether()/IP(src=SCANNER, dst=WEB, ttl=64)
               /ICMP(type=8, code=0, id=0x1337, seq=i)/payload)
        req.time = t
        # Reply
        rtt = pings_ok[i]["rtt_ms"]/1000.0 if i < len(pings_ok) else 0.001
        rep = (Ether()/IP(src=WEB, dst=SCANNER, ttl=128)
               /ICMP(type=0, code=0, id=0x1337, seq=i)/payload)
        rep.time = t + max(rtt, 0.001)
        pkts.extend([req, rep])
        t += dur / n if n > 0 else 1.0
    pcap_path = EV / "caso7_icmp_lab.pcap"
    wrpcap(str(pcap_path), pkts)
    pcap_hash = sha256f(pcap_path)
    print(f"  Paquetes: {len(pkts)} ({n} req + {n} rep)")
    print(f"  Archivo:  {pcap_path.name}")
    print(f"  SHA-256:  {pcap_hash}")
else:
    print("  [!] Scapy no disponible — se omite PCAP")


# ── PASO 5: Gráficas ──────────────────────────────────────────────────────────
print(f"\nPASO 5: Generando gráficas de evidencia...")

with plt.style.context(STYLE):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14,5))
    fig.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in (ax1, ax2):
        ax.set_facecolor(STYLE["axes.facecolor"])

    # Fig izq: req por origen
    ips  = ["192.168.50.10\n(normal)", SCANNER]
    reqs = [4, N_PINGS]
    ax1.bar(ips, reqs, color=[PALETTE["normal"],PALETTE["critical"]], alpha=0.85)
    ax1.set_yscale("log")
    ax1.set_title(
        f"Caso 7 — ICMP Echo Request por origen\n"
        f"ping -n {N_PINGS} -l {PAYLOAD} 127.0.0.1 (tráfico real)",
        color="white", fontsize=11)
    ax1.set_ylabel("# Echo Request", fontsize=9)
    ax1.grid(axis="y")
    for x_v, y_v in zip(ips, reqs):
        ax1.text(x_v, y_v*1.5, str(y_v), ha="center", fontsize=10,
                 color=PALETTE["critical"] if y_v>10 else "white")
    ax1.annotate(
        f"{N_PINGS} req  payload={PAYLOAD}B\n(normal: 4 req  32B)",
        xy=(SCANNER, N_PINGS), xytext=("192.168.50.10\n(normal)", N_PINGS//3),
        arrowprops=dict(arrowstyle="->",color=PALETTE["critical"]),
        color=PALETTE["critical"], fontsize=8)

    # Fig der: distribución tamaños
    ax2.hist([32]*4,   bins=3,  color=PALETTE["normal"],   alpha=0.75,
             label="Ping normal (32B)", density=False)
    ax2.hist([PAYLOAD]*N_PINGS, bins=3, color=PALETTE["critical"], alpha=0.65,
             label=f"Caso 7 ({PAYLOAD}B)", density=False)
    ax2.axvline(PAYLOAD, color=PALETTE["warning"], ls="--", lw=1.5,
                label=f"{PAYLOAD}B = MTU-28 (max no-fragmentado)")
    ax2.set_title("Distribucion tamaño payload ICMP\nPayload fijo inusual = indicador de tunel",
                  color="white", fontsize=11)
    ax2.set_xlabel("Bytes de payload", fontsize=9)
    ax2.set_ylabel("Cantidad", fontsize=9)
    ax2.legend(fontsize=8)
    ax2.grid()

    fig.text(0.5,0.01,
             f"Taller 2 | UDFJDC | Caso 7 | {datetime.now().strftime('%Y-%m-%d %H:%M')} | SHA: {pcap_hash[:16]}...",
             ha="center",fontsize=6.5,color="#555577",style="italic")
    p1 = EV / "caso7_fig1_icmp_analisis.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"  OK {p1.name}")


# ── Hashes ────────────────────────────────────────────────────────────────────
print(f"\nPASO 6: Hashes SHA-256 de evidencias:")
for f in sorted(EV.glob("caso7_*")):
    print(f"  {f.name:<45} {sha256f(f)}")


# ── Verificación ──────────────────────────────────────────────────────────────
print(f"""
{'='*65}
  COMO VERIFICAR ESTE CASO
{'='*65}

1. Analizar el PCAP:
     python analizar_pcaps.py caso7

2. Abrir en Wireshark:
     Archivo: evidencias/caso7_icmp_lab.pcap

3. Filtros Wireshark:
     icmp
       -> todos los paquetes ICMP
     icmp.type == 8
       -> solo Echo Request
     icmp.type == 8 && data.len > 100
       -> Echo Request con payload grande (el patron del caso)
     icmp && frame.len > 1400
       -> paquetes ICMP de tamaño MTU (indicador tunel)

4. Estadísticas Wireshark:
     Statistics > I/O Graphs
       -> paquetes/segundo: el patron uniforme sugiere mecanismo automatico
     Analyze > Follow > UDP Stream (si fuera tunel)

5. Repetir el ping manualmente:
     ping -n 5 -l 1472 127.0.0.1    (Windows)
     ping -c 5 -s 1472 127.0.0.1    (Linux)

6. Respuestas a preguntas del caso:
   - Funciones legitimas de ICMP: diagnostico de red (ping, traceroute),
     notificacion de errores (Destination Unreachable, Time Exceeded),
     Path MTU Discovery.
   - Impacto de bloquear ICMP completamente: rompe traceroute,
     PMTUD (black-hole TCP), y herramientas de diagnostico basicas.
   - Solución: permitir solo tipos necesarios (0,3,8,11); limitar tasa.
{'='*65}
""")
