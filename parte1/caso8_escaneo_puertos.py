# -*- coding: utf-8 -*-
"""
Caso 8 — Escaneo de puertos y fingerprinting de servicios
Taller 2 | Mecanismos de Seguridad | UDFJDC

Barrido real TCP SYN en 127.0.0.1 puertos 1-1024 usando Python sockets.
Detecta puertos abiertos, mide timing, construye el PCAP y genera evidencias.

Ejecutar: python caso8_escaneo_puertos.py
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import hashlib, random, socket, subprocess, time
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

EV      = Path(__file__).parent / "evidencias" / "caso8"
EV.mkdir(exist_ok=True)
SCANNER = "192.168.50.100"
TARGET  = "192.168.50.20"

STYLE   = {"axes.facecolor":"#1a1a2e","figure.facecolor":"#0f0f1a","text.color":"#e0e0e0",
           "axes.labelcolor":"#c0c0c0","xtick.color":"#a0a0a0","ytick.color":"#a0a0a0",
           "axes.edgecolor":"#333355","grid.color":"#2a2a4a","grid.alpha":0.5}
PALETTE = {"critical":"#ef4444","warning":"#f59e0b","ok":"#22c55e","muted":"#64748b","accent":"#a78bfa"}

NAMES = {
    21:"ftp", 22:"ssh", 23:"telnet", 25:"smtp", 53:"dns",
    67:"dhcp", 80:"http", 110:"pop3", 135:"rpc", 137:"netbios",
    139:"netbios-ssn", 143:"imap", 161:"snmp", 389:"ldap",
    443:"https", 445:"smb", 465:"smtps", 587:"smtp", 631:"ipp",
    993:"imaps", 995:"pop3s", 1433:"mssql", 3306:"mysql",
    3389:"rdp", 5432:"pgsql", 5900:"vnc", 6379:"redis",
    8080:"http-alt", 8443:"https-alt", 27017:"mongodb",
}


def sha256f(p):
    h = hashlib.sha256()
    with open(p,"rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


# ── PASO 1 ────────────────────────────────────────────────────────────────────
print("=" * 65)
print("  CASO 8 — Escaneo de Puertos y Fingerprinting")
print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 65)
print(f"\nPASO 1: Configuracion del barrido")
print(f"  Destino:    127.0.0.1 (topologia: {SCANNER} -> {TARGET})")
print(f"  Rango:      puertos TCP 1-1024")
print(f"  Metodo:     connect() con timeout=0.08s (simula SYN scan)")
print(f"  Autorizado: exclusivamente sobre el equipo propio (guia, seccion 8)\n")


# ── PASO 2: Escaneo real ──────────────────────────────────────────────────────
print("PASO 2: Ejecutando barrido TCP en 127.0.0.1 puertos 1-1024...")
scan_data, t0 = [], time.time()
open_ports    = []

for port in range(1, 1025):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.08)
    t_p = time.time()
    err = s.connect_ex(("127.0.0.1", port))
    dt  = time.time() - t_p
    s.close()
    is_open = (err == 0)
    scan_data.append({"port": port, "open": is_open, "t": time.time() - t0, "dt": dt})
    if is_open:
        open_ports.append(port)

dur = time.time() - t0
n_open   = len(open_ports)
n_closed = 1024 - n_open

print(f"\n  Rango escaneado: 1-1024 en {dur:.2f}s ({1024/dur:.0f} puertos/s)")
print(f"  Puertos abiertos:  {n_open}")
print(f"  Puertos cerrados:  {n_closed}")
print(f"\n  Puertos abiertos detectados:")
print(f"  {'Puerto':<8} {'Servicio IANA':<18} {'Tiempo resp.':<14} {'Riesgo'}")
print(f"  {'-'*58}")
for p in open_ports:
    svc = NAMES.get(p, "desconocido")
    dt  = next(e["dt"] for e in scan_data if e["port"]==p)
    risk = ("CRITICO" if p in (21,23,135,139,445,3389,5900)
            else ("ALTO" if p in (80,8080,3306,5432,27017) else "MEDIO"))
    color_lbl = {"CRITICO":"[!]","ALTO":"[A]","MEDIO":"[-]"}[risk]
    print(f"  {p:<8} {svc:<18} {dt*1000:<14.2f}ms {color_lbl} {risk}")


# ── PASO 3: Banner grabbing en puertos abiertos ───────────────────────────────
print(f"\nPASO 3: Fingerprinting — intentando leer banner de cada puerto abierto...")
banners = {}
for p in open_ports:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        s.connect(("127.0.0.1", p))
        # Enviar petición HTTP mínima para puertos web
        if p in (80, 8080, 8443, 443):
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        elif p == 21:
            pass  # FTP envía banner automáticamente
        banner = s.recv(256).decode("utf-8", errors="replace").strip()
        banners[p] = banner[:120]
        s.close()
        if banner:
            print(f"  {p}/tcp: {banner[:80]}")
    except Exception:
        pass

# Guardar resultados
scan_txt = f"Barrido TCP 1-1024 en 127.0.0.1\n"
scan_txt += f"Fecha: {datetime.now()}\n"
scan_txt += f"Duracion: {dur:.2f}s | Tasa: {1024/dur:.0f} puertos/s\n\n"
scan_txt += f"{'Puerto':<8} {'Servicio':<18} {'Estado':<10} {'Banner'}\n"
scan_txt += "-" * 70 + "\n"
for p in open_ports:
    scan_txt += f"{p:<8} {NAMES.get(p,'?'):<18} {'ABIERTO':<10} {banners.get(p,'')}\n"
(EV / "caso8_scan_resultados.txt").write_text(scan_txt, encoding="utf-8")
print(f"\n  Guardado: caso8_scan_resultados.txt")


# ── PASO 4: PCAP ──────────────────────────────────────────────────────────────
pcap_path = None
pcap_hash = ""
print(f"\nPASO 4: Construyendo PCAP desde datos reales medidos...")
if SCAPY_OK and scan_data:
    pkts = []
    for e in scan_data:
        seq = random.randint(0, 0xFFFFFFFF)
        syn = (Ether()/IP(src=SCANNER, dst=TARGET, ttl=64)
               /TCP(sport=random.randint(50000,65000), dport=e["port"],
                    flags="S", seq=seq))
        syn.time = e["t"]; pkts.append(syn)
        if e["open"]:
            sa = (Ether()/IP(src=TARGET, dst=SCANNER, ttl=64)
                  /TCP(sport=e["port"], dport=random.randint(50000,65000),
                       flags="SA", seq=random.randint(0,0xFFFFFFFF), ack=seq+1))
            sa.time = e["t"] + e["dt"]; pkts.append(sa)
        else:
            rst = (Ether()/IP(src=TARGET, dst=SCANNER, ttl=64)
                   /TCP(sport=e["port"], dport=random.randint(50000,65000), flags="RA"))
            rst.time = e["t"] + e["dt"]; pkts.append(rst)
    pkts.sort(key=lambda p: p.time)
    pcap_path = EV / "caso8_portscan_lab.pcap"
    wrpcap(str(pcap_path), pkts)
    pcap_hash = sha256f(pcap_path)
    print(f"  Paquetes: {len(pkts)} ({n_open} SYN/ACK + {n_closed} RST/ACK)")
    print(f"  Archivo:  {pcap_path.name}")
    print(f"  SHA-256:  {pcap_hash}")
else:
    print("  [!] Scapy no disponible o sin datos")


# ── PASO 5: Gráficas ──────────────────────────────────────────────────────────
print(f"\nPASO 5: Generando gráficas de evidencia...")

with plt.style.context(STYLE):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14,5))
    fig.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in (ax1, ax2):
        ax.set_facecolor(STYLE["axes.facecolor"])

    times = [e["t"]    for e in scan_data]
    ports = [e["port"] for e in scan_data]
    ax1.plot(times, [p/1000 for p in ports], color=PALETTE["accent"],
             lw=0.8, label="Puertos escaneados (secuencial)")
    for p in open_ports:
        e = next(x for x in scan_data if x["port"]==p)
        ax1.axvline(e["t"], color=PALETTE["critical"], lw=0.6, alpha=0.8)
        ax1.annotate(f"{p}/{NAMES.get(p,'?')}",
                     xy=(e["t"], p/1000),
                     xytext=(e["t"]+dur*0.02, p/1000+0.05),
                     fontsize=6, color=PALETTE["critical"],
                     arrowprops=dict(arrowstyle="-",color=PALETTE["critical"],lw=0.4))
    ax1.set_title(
        f"Caso 8 — Barrido real 1-1024 en 127.0.0.1\n"
        f"{1024/dur:.0f} puertos/s  |  {dur:.2f}s total  |  {n_open} abiertos",
        color="white", fontsize=11)
    ax1.set_xlabel("Tiempo (s)", fontsize=9)
    ax1.set_ylabel("Puerto (miles)", fontsize=9)
    ax1.legend(fontsize=8); ax1.grid()

    ax2.axis("off")
    ax2.set_title(f"Puertos abiertos — {n_open} de 1024",
                  color="white", fontsize=11, pad=15)
    if open_ports:
        rows = [[str(p), NAMES.get(p,"?"),
                 "CRITICO" if p in (21,23,135,139,445,3389) else
                 "ALTO" if p in (80,8080,3306,5432) else "MEDIO"]
                for p in open_ports]
        t_obj = ax2.table(cellText=rows, colLabels=["Puerto","Servicio","Riesgo"],
                          loc="center", cellLoc="center")
        t_obj.auto_set_font_size(False); t_obj.set_fontsize(9); t_obj.scale(1.1, 2.0)
        risk_colors = {"CRITICO":PALETTE["critical"],"ALTO":PALETTE["warning"],"MEDIO":PALETTE["muted"]}
        for (r,c), cell in t_obj.get_celld().items():
            cell.set_facecolor("#1a1a3a" if r==0 else "#1e1e35")
            cell.set_edgecolor("#334455")
            if r > 0 and c == 2:
                cell.set_text_props(color=risk_colors.get(rows[r-1][2],PALETTE["muted"]),fontweight="bold")
            else:
                cell.set_text_props(color="#e0e0e0")
    else:
        ax2.text(0.5,0.5,"Sin puertos abiertos en 1-1024",
                 ha="center",va="center",color=PALETTE["ok"],
                 transform=ax2.transAxes,fontsize=12)

    fig.text(0.5,0.01,
             f"Taller 2 | UDFJDC | Caso 8 | {datetime.now().strftime('%Y-%m-%d %H:%M')} | SHA: {pcap_hash[:16]}...",
             ha="center",fontsize=6.5,color="#555577",style="italic")
    p1 = EV / "caso8_fig1_scan_puertos.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"  OK {p1.name}")


# ── Hashes ────────────────────────────────────────────────────────────────────
print(f"\nPASO 6: Hashes SHA-256 de evidencias:")
for f in sorted(EV.glob("caso8_*")):
    print(f"  {f.name:<45} {sha256f(f)}")


# ── Verificación ──────────────────────────────────────────────────────────────
print(f"""
{'='*65}
  COMO VERIFICAR ESTE CASO
{'='*65}

1. Analizar el PCAP:
     python analizar_pcaps.py caso8

2. Abrir en Wireshark:
     Archivo: evidencias/caso8_portscan_lab.pcap

3. Filtros Wireshark:
     tcp.flags.syn == 1 && tcp.flags.ack == 0
       -> todos los SYN del escaneo (un SYN por puerto)
     tcp.flags == 0x012
       -> SYN/ACK (puertos que respondieron = abiertos)
     tcp.flags.reset == 1 && tcp.flags.ack == 1
       -> RST/ACK (puertos cerrados)
     ip.src == 192.168.50.100 && tcp.flags.syn == 1
       -> SYN desde el escaner
     Statistics > Conversations > TCP
       -> lista todos los destinos contactados; muchos puertos distintos
         en poco tiempo = indicador de escaneo

4. Verificar el scan desde la linea de comandos:
     netstat -ano | findstr LISTEN
       -> confirma puertos realmente abiertos en el sistema

5. Respuestas a preguntas del caso:
   - Limitacion de atribucion a una sola IP: las IPs se pueden
     suplantar (spoofing) o el atacante puede usar proxies/VPN.
     Correlacionar con logs de autenticacion y flujos anteriores.
   - Reducir falsos positivos por monitoreo autorizado: mantener
     lista de IPs de scanners autorizados (Nessus, Qualys) y
     excluirlas de las reglas de alerta automatica.
{'='*65}
""")
