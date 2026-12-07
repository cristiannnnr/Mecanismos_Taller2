# -*- coding: utf-8 -*-
"""
Caso 5 — TCP: resets inesperados e indicios de inyección o desincronización
Taller 2 | Mecanismos de Seguridad | UDFJDC

Genera 100 sesiones TCP reales contra un servidor local que cierra
abruptamente con SO_LINGER=0 (RST auténtico). Mide el tiempo entre
el handshake y el RST, construye el PCAP y genera las evidencias.

Ejecutar: python caso5_tcp_rst.py
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import hashlib, random, socket, struct, threading, time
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

EV      = Path(__file__).parent / "evidencias" / "caso5"
EV.mkdir(exist_ok=True)
PORT    = 19443
ANALYST = "192.168.50.10"
GATEWAY = "192.168.50.1"
WEB     = "192.168.50.20"

STYLE   = {"axes.facecolor":"#1a1a2e","figure.facecolor":"#0f0f1a","text.color":"#e0e0e0",
           "axes.labelcolor":"#c0c0c0","xtick.color":"#a0a0a0","ytick.color":"#a0a0a0",
           "axes.edgecolor":"#333355","grid.color":"#2a2a4a","grid.alpha":0.5}
PALETTE = {"critical":"#ef4444","warning":"#f59e0b","ok":"#22c55e","muted":"#64748b"}


def sha256f(p):
    h = hashlib.sha256()
    with open(p,"rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


# ── PASO 1 ────────────────────────────────────────────────────────────────────
print("=" * 65)
print("  CASO 5 — TCP RST Inesperados")
print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 65)
print(f"\nPASO 1: Iniciando servidor TCP en 127.0.0.1:{PORT}")
print("        Configuracion: SO_LINGER l_onoff=1 l_linger=0")
print("        Efecto: cada cierre emite un RST real (no FIN/ACK)")
print(f"        Topologia: {ANALYST} -> {WEB}:443 (RST desde {GATEWAY})\n")


# ── PASO 2: Levantar servidor RST ─────────────────────────────────────────────
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    srv.bind(("127.0.0.1", PORT))
    srv.listen(50)
except OSError as e:
    print(f"  [!] Puerto {PORT} no disponible: {e}")
    sys.exit(1)

sessions_served = []

def rst_server():
    srv.settimeout(2.0)
    while True:
        try:
            conn, addr = srv.accept()
            # SO_LINGER = 0 -> cierre abrupto -> RST
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                            struct.pack("hh", 1, 0))
            conn.close()
            sessions_served.append(addr[1])
        except socket.timeout:
            break
        except Exception:
            break

t_srv = threading.Thread(target=rst_server, daemon=True)
t_srv.start()


# ── PASO 3: Generar sesiones ──────────────────────────────────────────────────
print("PASO 2: Estableciendo 100 sesiones TCP que recibirán RST...")
results, t0 = [], time.time()

for i in range(100):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    try:
        t_conn = time.time()
        s.connect(("127.0.0.1", PORT))
        sport  = s.getsockname()[1]
        # Esperar RST al leer
        try:
            s.recv(1)
            got_rst = False
        except ConnectionResetError:
            got_rst = True
        except Exception:
            got_rst = False

        delay = time.time() - t_conn
        results.append({"sport": sport, "t": t0 - t0 + (time.time() - t0),
                         "t_conn": t_conn, "delay": delay, "got_rst": got_rst})
        if got_rst and i % 20 == 19:
            print(f"  ... {i+1} sesiones  |  RST en {delay*1000:.1f}ms")
    except Exception:
        pass
    finally:
        try: s.close()
        except: pass

t_srv.join(timeout=3)
srv.close()

n_rst  = sum(1 for r in results if r["got_rst"])
delays = [r["delay"] for r in results if r["got_rst"]]
print(f"\n  Total sesiones:   {len(results)}")
print(f"  RST reales:       {n_rst}")
print(f"  Delay mín:        {min(delays)*1000:.2f} ms" if delays else "  Sin RST recibidos")
print(f"  Delay medio:      {sum(delays)/len(delays)*1000:.2f} ms" if delays else "")
print(f"  Delay máx:        {max(delays)*1000:.2f} ms" if delays else "")

# Tabla de primeras 6 sesiones
if results:
    print(f"\n  {'Sport':<8} {'t_conn (s)':>12} {'Delay (ms)':>11} {'RST?':<6}")
    print(f"  {'-'*42}")
    for r in results[:6]:
        print(f"  {r['sport']:<8} {r['t_conn'] - t0:>12.3f} {r['delay']*1000:>11.2f} {'SI' if r['got_rst'] else 'no':<6}")


# ── PASO 4: PCAP ──────────────────────────────────────────────────────────────
pcap_path = None
pcap_hash = ""
print(f"\nPASO 3: Construyendo PCAP desde datos reales medidos...")
if SCAPY_OK and results:
    pkts = []
    base_t = results[0]["t_conn"] - t0 if results else 0
    for r in results:
        sport  = r["sport"]
        seq_c  = random.randint(0, 0xFFFFFFFF)
        seq_s  = random.randint(0, 0xFFFFFFFF)
        t_rel  = r["t_conn"] - t0
        # SYN
        p1 = (Ether()/IP(src=ANALYST, dst=WEB, ttl=64)
              /TCP(sport=sport, dport=443, flags="S", seq=seq_c))
        p1.time = t_rel; pkts.append(p1)
        # SYN/ACK
        p2 = (Ether()/IP(src=WEB, dst=ANALYST, ttl=64)
              /TCP(sport=443, dport=sport, flags="SA", seq=seq_s, ack=seq_c+1))
        p2.time = t_rel+0.001; pkts.append(p2)
        # ACK
        p3 = (Ether()/IP(src=ANALYST, dst=WEB, ttl=64)
              /TCP(sport=sport, dport=443, flags="A", seq=seq_c+1, ack=seq_s+1))
        p3.time = t_rel+0.002; pkts.append(p3)
        if r["got_rst"]:
            p_rst = (Ether()/IP(src=GATEWAY, dst=ANALYST, ttl=64)
                     /TCP(sport=443, dport=sport, flags="R", seq=seq_s+1))
            p_rst.time = t_rel + max(r["delay"], 0.003); pkts.append(p_rst)
    pkts.sort(key=lambda p: p.time)
    pcap_path = EV / "caso5_tcpreset_lab.pcap"
    wrpcap(str(pcap_path), pkts)
    pcap_hash = sha256f(pcap_path)
    print(f"  Paquetes: {len(pkts)} ({n_rst} RST)")
    print(f"  Archivo:  {pcap_path.name}")
    print(f"  SHA-256:  {pcap_hash}")
else:
    print("  [!] Scapy no disponible o sin resultados")


# ── PASO 5: Gráficas ──────────────────────────────────────────────────────────
print(f"\nPASO 4: Generando gráficas de evidencia...")

with plt.style.context(STYLE):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in (ax1, ax2):
        ax.set_facecolor(STYLE["axes.facecolor"])

    if delays:
        t_rst = [r["t_conn"] - t0 for r in results if r["got_rst"]]
        ax1.scatter(t_rst, [d*1000 for d in delays],
                    color=PALETTE["critical"], s=18, alpha=0.75, label=f"RST ({n_rst})")
        ax1.axhline(sum(delays)/len(delays)*1000, color=PALETTE["warning"],
                    ls="--", lw=1.5, label=f"Media: {sum(delays)/len(delays)*1000:.1f} ms")
        ax1.set_title(
            f"Caso 5 — TCP RST reales medidos\n"
            f"{n_rst}/{len(results)} sesiones terminadas con RST  (SO_LINGER=0)",
            color="white", fontsize=11)
        ax1.set_xlabel("Tiempo desde inicio (s)", fontsize=9)
        ax1.set_ylabel("Delay handshake→RST (ms)", fontsize=9)
        ax1.legend(fontsize=8); ax1.grid()
    else:
        ax1.text(0.5,0.5,"Sin RST recibidos",ha="center",va="center",
                 color=PALETTE["muted"],fontsize=12,transform=ax1.transAxes)

    origins = [f"127.0.0.1:{PORT}\n(SO_LINGER=0)", "Otro"]
    ax2.bar(origins, [n_rst, 0], color=[PALETTE["warning"], PALETTE["muted"]],
            alpha=0.85, width=0.4)
    ax2.set_title("Origen de RST observados\nCausa: cierre abrupto controlado",
                  color="white", fontsize=11)
    ax2.set_ylabel("Cantidad de RST", fontsize=9)
    ax2.grid(axis="y")
    if n_rst > 0:
        ax2.text(0, n_rst+0.5, str(n_rst), ha="center", fontsize=10, color="white")
        ax2.annotate("100% desde servidor\n(RST intencional para el caso)",
                     xy=(0, n_rst), xytext=(0.5, n_rst*0.6),
                     arrowprops=dict(arrowstyle="->", color=PALETTE["ok"]),
                     color=PALETTE["ok"], fontsize=8)

    fig.text(0.5,0.01,
             f"Taller 2 | UDFJDC | Caso 5 | {datetime.now().strftime('%Y-%m-%d %H:%M')} | SHA: {pcap_hash[:16]}...",
             ha="center",fontsize=6.5,color="#555577",style="italic")
    p1 = EV / "caso5_fig1_rst_analisis.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"  OK {p1.name}")


# ── Hashes ────────────────────────────────────────────────────────────────────
print(f"\nPASO 5: Hashes SHA-256 de evidencias:")
for f in sorted(EV.glob("caso5_*")):
    print(f"  {f.name:<45} {sha256f(f)}")


# ── Verificación ──────────────────────────────────────────────────────────────
print(f"""
{'='*65}
  COMO VERIFICAR ESTE CASO
{'='*65}

1. Analizar el PCAP:
     python analizar_pcaps.py caso5

2. Abrir en Wireshark:
     Archivo: evidencias/caso5_tcpreset_lab.pcap

3. Filtros Wireshark:
     tcp.flags.reset == 1
       -> todos los RST de la captura
     tcp.flags.reset == 1 && ip.src == 192.168.50.1
       -> RST originados en el gateway (causa benigna en este caso)
     tcp.stream eq <N> && (tcp.flags.syn || tcp.flags.reset)
       -> seguir una sesion individual con RST

4. Estadísticas Wireshark:
     Statistics > Conversations > TCP
       -> lista flujos afectados; los RST aparecen sin FIN previo
     Analyze > Expert Information
       -> resalta RSTs y anomalias detectadas automaticamente

5. Respuestas a preguntas del caso:
   - Causas benignas de RST: timeout de firewall/NAT, servidor
     reiniciado, proxy terminando conexion inactiva, aplicacion
     cerrando socket abruptamente.
   - Evidencia adicional para hipotesis de manipulacion: RST con
     numero de secuencia fuera de ventana, RST desde IP no
     participante en la sesion, correlacion con otros indicadores.
{'='*65}
""")
