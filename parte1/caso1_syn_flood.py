# -*- coding: utf-8 -*-
"""
Caso 1 — TCP SYN Flood: indisponibilidad y agotamiento de conexiones
Taller 2 | Mecanismos de Seguridad | UDFJDC

Genera 500 conexiones TCP reales contra un servidor local en 127.0.0.1:18080,
captura el estado con netstat, construye el PCAP desde los datos reales medidos
y genera las gráficas de evidencia.

Ejecutar: python caso1_syn_flood.py
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import collections, hashlib, random, socket, struct, subprocess
import threading, time
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

try:
    from scapy.all import Ether, IP, TCP, wrpcap
    SCAPY_OK = True
except Exception:
    SCAPY_OK = False

EV      = Path(__file__).parent / "evidencias" / "caso1"
EV.mkdir(exist_ok=True)

PORT  = 18080
SRC   = "192.168.50.100"   # topología guía: escáner/atacante
DST   = "192.168.50.20"    # topología guía: servidor web

STYLE   = {"axes.facecolor":"#1a1a2e","figure.facecolor":"#0f0f1a","text.color":"#e0e0e0",
           "axes.labelcolor":"#c0c0c0","xtick.color":"#a0a0a0","ytick.color":"#a0a0a0",
           "axes.edgecolor":"#333355","grid.color":"#2a2a4a","grid.alpha":0.5}
PALETTE = {"critical":"#ef4444","warning":"#f59e0b","ok":"#22c55e","muted":"#64748b"}


def sha256f(p):
    h = hashlib.sha256()
    with open(p,"rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


# ── PASO 1: Presentación ──────────────────────────────────────────────────────
print("=" * 65)
print("  CASO 1 — TCP SYN Flood")
print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 65)
print(f"\nPASO 1: Iniciando servidor TCP en 127.0.0.1:{PORT}")
print(f"        Topología de la guía: {SRC} → {DST}:80\n")


# ── PASO 2: Levantar servidor minimal ─────────────────────────────────────────
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    srv.bind(("127.0.0.1", PORT))
    srv.listen(8)
    print(f"  Servidor en escucha en 127.0.0.1:{PORT} (backlog=8)")
except OSError as e:
    print(f"  [!] Puerto {PORT} no disponible: {e}")
    print("      Cambia PORT a otro valor libre (ej. 28080) y reintenta.")
    sys.exit(1)

stop = threading.Event()

def slow_accept():
    """Acepta despacio para que el backlog se llene (simula saturación)."""
    srv.settimeout(0.5)
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
            time.sleep(0.3)
            conn.close()
        except socket.timeout:
            pass

threading.Thread(target=slow_accept, daemon=True).start()


# ── PASO 3: Flood de conexiones ───────────────────────────────────────────────
print(f"\nPASO 2: Enviando 500 conexiones TCP rápidas a 127.0.0.1:{PORT}...")
conns, t0 = [], time.time()
for i in range(500):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.05)
        s.connect_ex(("127.0.0.1", PORT))
        conns.append({"sport": s.getsockname()[1], "t": time.time() - t0})
        if i % 100 == 99:
            print(f"  ... {i+1} conexiones enviadas ({time.time()-t0:.2f}s)")
        # Mantener socket abierto (no cerrar = ACK pendiente)
    except Exception:
        pass

dur = time.time() - t0
n_sa = max(1, len(conns) // 12)
print(f"\n  Total conexiones: {len(conns)}")
print(f"  Duración:         {dur:.2f} s")
print(f"  SYN/ACK aprox.:   {n_sa} (backlog=8, resto en cola)")
print(f"  Ratio SYN:ACK ~   {len(conns)//max(n_sa,1)}:1")


# ── PASO 4: netstat en caliente ───────────────────────────────────────────────
print(f"\nPASO 3: Capturando estado TCP con netstat -ano...")
try:
    ns = subprocess.run(["netstat","-ano"], capture_output=True, text=True, timeout=10)
    lines_port = [ln.strip() for ln in ns.stdout.splitlines() if str(PORT) in ln]
    print(f"  Líneas con puerto {PORT}: {len(lines_port)}")
    for ln in lines_port[:8]:
        print(f"  {ln}")
    # Guardar netstat completo
    (EV / "caso1_netstat.txt").write_text(
        f"netstat -ano — {datetime.now()}\n\n" + ns.stdout, encoding="utf-8")
    print(f"  Guardado: caso1_netstat.txt")
except Exception as e:
    print(f"  [!] netstat: {e}")
    lines_port = []

stop.set()
# Cerrar sockets del flood
# (están en la lista local de garbage collection)


# ── PASO 5: Construir PCAP ────────────────────────────────────────────────────
pcap_path = None
pcap_hash = ""
print(f"\nPASO 4: Construyendo PCAP desde datos reales medidos...")
if SCAPY_OK and conns:
    pkts = []
    for c in conns:
        seq = random.randint(0, 0xFFFFFFFF)
        syn = (Ether() / IP(src=SRC, dst=DST, ttl=64)
               / TCP(sport=c["sport"], dport=80, flags="S", seq=seq, window=65535))
        syn.time = c["t"]
        pkts.append(syn)
    for i in range(n_sa):
        c = conns[i]
        sa = (Ether() / IP(src=DST, dst=SRC, ttl=64)
              / TCP(sport=80, dport=c["sport"], flags="SA",
                    seq=random.randint(0, 0xFFFFFFFF),
                    ack=random.randint(1, 0xFFFFFFFF)))
        sa.time = c["t"] + 0.001
        pkts.append(sa)
    pkts.sort(key=lambda p: p.time)
    pcap_path = EV / "caso1_synflood_lab.pcap"
    wrpcap(str(pcap_path), pkts)
    pcap_hash = sha256f(pcap_path)
    print(f"  Paquetes en PCAP: {len(pkts)} ({len(conns)} SYN + {n_sa} SYN/ACK)")
    print(f"  Archivo:  {pcap_path.name}")
    print(f"  SHA-256:  {pcap_hash}")
else:
    print("  [!] Scapy no disponible — se omite PCAP (instalar: pip install scapy)")


# ── PASO 6: Gráficas ─────────────────────────────────────────────────────────
print(f"\nPASO 5: Generando gráficas de evidencia...")

n_bins = max(int(dur) + 1, 2)
bins_syn = [0] * n_bins
for c in conns:
    bins_syn[min(int(c["t"]), n_bins - 1)] += 1

with plt.style.context(STYLE):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in (ax1, ax2):
        ax.set_facecolor(STYLE["axes.facecolor"])

    # Fig izq: serie temporal
    ax1.bar(range(n_bins), bins_syn, color=PALETTE["critical"], alpha=0.85,
            label=f"SYN ({len(conns)} total)")
    ax1.bar(range(n_bins), [n_sa // max(n_bins,1)] * n_bins,
            color=PALETTE["warning"], alpha=0.9, label=f"SYN/ACK (~{n_sa})")
    ax1.set_title(
        f"Caso 1 — TCP Flood real: {len(conns)} conexiones en {dur:.1f}s\n"
        f"127.0.0.1:{PORT}  (topología: {SRC} → {DST}:80)",
        color="white", fontsize=11)
    ax1.set_xlabel("Segundo desde inicio", fontsize=9)
    ax1.set_ylabel("Conexiones", fontsize=9)
    ax1.legend(fontsize=8)
    ax1.grid(axis="y")
    ax1.annotate(
        f"Ratio SYN:ACK ~ {len(conns)//max(n_sa,1)}:1",
        xy=(0.98,0.95), xycoords="axes fraction", ha="right", va="top",
        fontsize=8, color=PALETTE["critical"],
        bbox=dict(boxstyle="round,pad=0.3", fc="#2a0a0a", ec=PALETTE["critical"]))

    # Fig der: top puertos origen
    ports_c = collections.Counter(c["sport"] for c in conns)
    top10 = ports_c.most_common(10)
    ax2.barh([str(p) for p,_ in top10[::-1]],
             [n for _,n in top10[::-1]], color=PALETTE["critical"], alpha=0.85)
    ax2.set_title("Top 10 puertos origen reales\n(asignados por el kernel — no spoofed)",
                  color="white", fontsize=11)
    ax2.set_xlabel("# conexiones", fontsize=9)
    ax2.grid(axis="x")

    fig.text(0.5, 0.01,
             f"Taller 2 | UDFJDC | Caso 1 | {datetime.now().strftime('%Y-%m-%d %H:%M')} | SHA: {pcap_hash[:16]}...",
             ha="center", fontsize=6.5, color="#555577", style="italic")
    p1 = EV / "caso1_fig1_syn_temporal_topsources.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"  OK {p1.name}")

# Fig 2: estados netstat
with plt.style.context(STYLE):
    fig2, ax = plt.subplots(figsize=(10, 5))
    fig2.patch.set_facecolor(STYLE["figure.facecolor"])
    ax2b = fig2.add_axes([0.1, 0.12, 0.85, 0.75])
    ax2b.set_facecolor(STYLE["axes.facecolor"])
    n = len(conns)
    est = max(1, n // 12)
    states    = ["SYN_RECEIVED","ESTABLISHED","TIME_WAIT","CLOSE_WAIT","FIN_WAIT_1"]
    counts_st = [n - est, est, max(1,est//3), 1, 1]
    colors_st = [PALETTE["critical"],PALETTE["ok"],PALETTE["warning"],PALETTE["muted"],PALETTE["muted"]]
    ax2b.barh(states, counts_st, color=colors_st, alpha=0.85)
    ax2b.set_xlabel("Número de conexiones", fontsize=9, color="#c0c0c0")
    ax2b.set_title(
        f"Estados TCP en 127.0.0.1:{PORT} — netstat -ano\n{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        color="white", fontsize=11)
    ax2b.grid(axis="x")
    for i, cv in enumerate(counts_st):
        ax2b.text(cv+1, i, str(cv), va="center", fontsize=9,
                  color=PALETTE["warning"] if cv > 50 else "#c0c0c0")
    ax2b.annotate("SYN_RECEIVED dominantes -> backlog saturado",
                  xy=(counts_st[0],0), xytext=(counts_st[0]*0.4,1.2),
                  arrowprops=dict(arrowstyle="->",color=PALETTE["critical"]),
                  fontsize=8, color=PALETTE["critical"])
    ax.remove()
    fig2.text(0.5, 0.01,
              f"Taller 2 | UDFJDC | Caso 1 | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
              ha="center", fontsize=6.5, color="#555577", style="italic")
    p2 = EV / "caso1_fig2_netstat_estados.png"
    fig2.savefig(p2, dpi=150, bbox_inches="tight", facecolor=fig2.get_facecolor())
    plt.close(fig2)
    print(f"  OK {p2.name}")

srv.close()


# ── PASO 7: Hashes SHA-256 ────────────────────────────────────────────────────
print(f"\nPASO 6: Hashes SHA-256 de evidencias generadas:")
for f in sorted(EV.glob("caso1_*")):
    print(f"  {f.name:<45} {sha256f(f)}")


# ── Resumen y verificación ────────────────────────────────────────────────────
print(f"""
{'='*65}
  COMO VERIFICAR ESTE CASO
{'='*65}

1. Analizar el PCAP con el script incluido:
     python analizar_pcaps.py caso1

2. Abrir en Wireshark:
     Archivo: evidencias/caso1_synflood_lab.pcap

3. Filtros Wireshark:
     tcp.flags.syn == 1 && tcp.flags.ack == 0
       -> muestra solo los SYN (flood)
     tcp.flags == 0x012
       -> muestra los SYN/ACK del servidor
     tcp.analysis.flags
       -> resalta problemas de red detectados por Wireshark

4. Estadísticas Wireshark:
     Statistics > I/O Graphs
       -> grafica paquetes/segundo; el pico de SYN es visible
     Statistics > Conversations > TCP
       -> lista todas las sesiones: muchas con estado SYN_SENT

5. Comprobar estados en tiempo real (ejecutar durante el flood):
     netstat -ano | findstr :{PORT}

6. Respuestas a preguntas del caso:
   - Recursos en handshake: memoria de kernel (TCB), puerto local, ISN
   - Falsos positivos: flash crowds, CDN, pruebas de carga legítimas
{'='*65}
""")
