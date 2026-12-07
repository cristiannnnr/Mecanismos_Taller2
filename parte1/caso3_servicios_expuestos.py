# -*- coding: utf-8 -*-
"""
Caso 3 — Exposición de servicios HTTP, FTP y otros servicios heredados
Taller 2 | Mecanismos de Seguridad | UDFJDC

Inventario real del equipo analista:
  - netstat -ano  (puertos en escucha)
  - ipconfig /all (interfaces de red)
  - netsh advfirewall (estado del firewall)
  - tasklist       (servicios activos)
  - Barrido Python sockets 1-1024 en 127.0.0.1

Ejecutar: python caso3_servicios_expuestos.py
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import collections, hashlib, socket, subprocess, time
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

EV      = Path(__file__).parent / "evidencias" / "caso3"
EV.mkdir(exist_ok=True)

STYLE   = {"axes.facecolor":"#1a1a2e","figure.facecolor":"#0f0f1a","text.color":"#e0e0e0",
           "axes.labelcolor":"#c0c0c0","xtick.color":"#a0a0a0","ytick.color":"#a0a0a0",
           "axes.edgecolor":"#333355","grid.color":"#2a2a4a","grid.alpha":0.5}
PALETTE = {"critical":"#ef4444","warning":"#f59e0b","ok":"#22c55e","muted":"#64748b","normal":"#38bdf8"}

RISK_PORTS = {
    21:"FTP (claro)",23:"Telnet",25:"SMTP",69:"TFTP",110:"POP3",
    135:"RPC",137:"NetBIOS",139:"NetBIOS",161:"SNMP",389:"LDAP",
    445:"SMB",512:"rexec",513:"rlogin",514:"rsh",1433:"MSSQL",
    3306:"MySQL",3389:"RDP",5900:"VNC",6379:"Redis",27017:"MongoDB"
}
MED_PORTS = {80:"HTTP",8080:"HTTP-alt",8443:"HTTPS-alt",3306:"MySQL",5432:"PostgreSQL"}
LOW_PORTS = {22:"SSH",443:"HTTPS",993:"IMAPS",995:"POP3S"}


def sha256f(p):
    h = hashlib.sha256()
    with open(p,"rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


def run(cmd, timeout=15):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace")
    except Exception as e:
        class _R:
            stdout=""; stderr=str(e); returncode=-1
        return _R()


def risk_level(p):
    if p in RISK_PORTS: return 5, PALETTE["critical"],  RISK_PORTS[p]
    if p in MED_PORTS:  return 4, PALETTE["warning"],   MED_PORTS[p]
    if p in LOW_PORTS:  return 2, PALETTE["ok"],        LOW_PORTS[p]
    return 3, PALETTE["muted"], "desconocido"


# ── PASO 1 ────────────────────────────────────────────────────────────────────
print("=" * 65)
print("  CASO 3 — Exposicion de Servicios")
print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 65)
print("\nPASO 1: Capturando netstat -ano del equipo analista...")

ns = run(["netstat","-ano"])
netstat_txt = ns.stdout

listening_raw = []
for ln in netstat_txt.splitlines():
    if "LISTEN" in ln.upper() or "ESCUCHANDO" in ln.upper():
        listening_raw.append(ln.strip())

print(f"  Puertos en escucha detectados: {len(listening_raw)}")
for ln in listening_raw[:15]:
    print(f"  {ln}")
if len(listening_raw) > 15:
    print(f"  ... ({len(listening_raw)-15} mas)")

(EV / "caso3_netstat.txt").write_text(
    f"netstat -ano — {datetime.now()}\n\n" + netstat_txt, encoding="utf-8")
print(f"  Guardado: caso3_netstat.txt")


# ── PASO 2 ────────────────────────────────────────────────────────────────────
print(f"\nPASO 2: Capturando ipconfig /all...")
ipc = run(["ipconfig","/all"])
(EV / "caso3_ipconfig.txt").write_text(ipc.stdout or "(sin output)", encoding="utf-8")
# Extraer IPs reales
ips_found = []
for ln in ipc.stdout.splitlines():
    if "IPv4" in ln or "IPv6" in ln or "Direcci" in ln:
        m = [x for x in ln.split() if "." in x or ":" in x]
        if m: ips_found.append(m[-1].strip("()"))
print(f"  IPs del equipo: {ips_found[:6]}")
print(f"  Guardado: caso3_ipconfig.txt")


# ── PASO 3 ────────────────────────────────────────────────────────────────────
print(f"\nPASO 3: Verificando estado del firewall (netsh advfirewall)...")
fw = run(["netsh","advfirewall","show","allprofiles","state"])
fw_txt = fw.stdout
fw_on  = "ON" in fw_txt.upper() or "ACTIVO" in fw_txt.upper()
print(f"  Firewall activo: {'SI' if fw_on else 'NO (!)'}")
for ln in fw_txt.splitlines()[:8]:
    if ln.strip(): print(f"  {ln}")
(EV / "caso3_firewall.txt").write_text(fw_txt or "(sin output)", encoding="utf-8")


# ── PASO 4 ────────────────────────────────────────────────────────────────────
print(f"\nPASO 4: Barrido real de puertos TCP 1-1024 en 127.0.0.1...")
t0 = time.time()
open_ports = []
for port in range(1, 1025):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.08)
    if s.connect_ex(("127.0.0.1", port)) == 0:
        open_ports.append(port)
    s.close()
dur_scan = time.time() - t0

print(f"  Rango escaneado: 1-1024 en {dur_scan:.1f}s ({1024/dur_scan:.0f} puertos/s)")
print(f"  Puertos abiertos en loopback: {open_ports}")
for p in open_ports:
    rl, _, srv_name = risk_level(p)
    print(f"    {p}/tcp  {srv_name}  (riesgo {rl}/5)")


# ── PASO 5 ────────────────────────────────────────────────────────────────────
print(f"\nPASO 5: Generando gráficas de evidencia...")

with plt.style.context(STYLE):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))
    fig.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in (ax1, ax2):
        ax.set_facecolor(STYLE["axes.facecolor"])

    if open_ports:
        risks  = [risk_level(p)[0] for p in open_ports]
        colors = [risk_level(p)[1] for p in open_ports]
        ax1.bar([str(p) for p in open_ports], risks, color=colors, alpha=0.85)
        ax1.set_title(
            f"Caso 3 — Puertos abiertos en 127.0.0.1 (1-1024)\n"
            f"{len(open_ports)} detectados en {dur_scan:.1f}s (escaneo real Python sockets)",
            color="white", fontsize=11)
        ax1.set_xlabel("Puerto", fontsize=9)
        ax1.set_ylabel("Nivel de riesgo (1=bajo, 5=critico)", fontsize=9)
        ax1.tick_params(axis="x", rotation=45)
        ax1.grid(axis="y")
        ax1.axhline(4, color=PALETTE["critical"], ls="--", lw=1, alpha=0.5, label="Umbral alto (4)")
        ax1.legend(fontsize=8)
    else:
        ax1.text(0.5, 0.5, "Sin puertos abiertos\nen rango 1-1024",
                 ha="center", va="center", color="white", fontsize=12,
                 transform=ax1.transAxes)
        ax1.set_title("Caso 3 — Puertos TCP 1-1024 en loopback", color="white", fontsize=11)

    # Tabla de puertos en escucha (netstat real)
    ax2.axis("off")
    ax2.set_title(
        f"Puertos TCP en escucha — equipo analista\n"
        f"netstat -ano | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        color="white", fontsize=11, pad=15)
    rows = [[ln[:55]] for ln in listening_raw[:18]]
    if rows:
        t_obj = ax2.table(cellText=rows, colLabels=["netstat -ano (LISTENING)"],
                          loc="center", cellLoc="left")
        t_obj.auto_set_font_size(False); t_obj.set_fontsize(7.5); t_obj.scale(1.1, 1.6)
        for (r,c), cell in t_obj.get_celld().items():
            cell.set_facecolor("#1a1a3a" if r==0 else "#1e1e35")
            cell.set_edgecolor("#334455")
            cell.set_text_props(color="#e0e0e0", fontfamily="monospace")
    else:
        ax2.text(0.5,0.5,"Sin puertos en escucha detectados",
                 ha="center",va="center",color="white",transform=ax2.transAxes)

    fig.text(0.5,0.01,
             f"Taller 2 | UDFJDC | Caso 3 | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
             ha="center",fontsize=6.5,color="#555577",style="italic")
    p1 = EV / "caso3_fig1_riesgo_inventario.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"  OK {p1.name}")

# Fig 2: estado firewall
with plt.style.context(STYLE):
    fig2, ax = plt.subplots(figsize=(12, 5))
    fig2.patch.set_facecolor(STYLE["figure.facecolor"])
    ax.set_facecolor(STYLE["axes.facecolor"])
    ax.axis("off")
    ax.set_title("Caso 3 — Estado del Firewall (netsh advfirewall show allprofiles)",
                 color="white", fontsize=11, pad=15)
    fw_lines = [ln for ln in fw_txt.splitlines() if ln.strip()][:20]
    for i, ln in enumerate(fw_lines):
        color = (PALETTE["ok"] if ("ON" in ln.upper() or "ACTIVO" in ln.upper())
                 else (PALETTE["critical"] if ("OFF" in ln.upper() or "DESACTIV" in ln.upper())
                       else "#c0c0c0"))
        ax.text(0.02, 0.96 - i*0.047, ln.rstrip(),
                transform=ax.transAxes, fontsize=8,
                color=color, fontfamily="monospace")
    fig2.text(0.5,0.01,
              f"Taller 2 | UDFJDC | Caso 3 | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
              ha="center",fontsize=6.5,color="#555577",style="italic")
    p2 = EV / "caso3_fig2_auth_log.png"
    fig2.savefig(p2, dpi=150, bbox_inches="tight", facecolor=fig2.get_facecolor())
    plt.close(fig2)
    print(f"  OK {p2.name}")


# ── Hashes ────────────────────────────────────────────────────────────────────
print(f"\nPASO 6: Hashes SHA-256 de evidencias:")
for f in sorted(EV.glob("caso3_*")):
    print(f"  {f.name:<45} {sha256f(f)}")


# ── Verificación ──────────────────────────────────────────────────────────────
print(f"""
{'='*65}
  COMO VERIFICAR ESTE CASO
{'='*65}

1. Repetir inventario manualmente:
     netstat -ano
     netstat -ano | findstr LISTENING
     netsh advfirewall show allprofiles state
     ipconfig /all
     tasklist /svc

2. Ver evidencias generadas:
     evidencias/caso3_netstat.txt
     evidencias/caso3_ipconfig.txt
     evidencias/caso3_firewall.txt
     evidencias/caso3_fig1_riesgo_inventario.png
     evidencias/caso3_fig2_auth_log.png

3. Verificar trafico de red relacionado:
     Wireshark en vivo, filtro: tcp.flags.syn==1 && tcp.flags.ack==0
       -> muestra intentos de conexion entrantes a los puertos expuestos
     Wireshark en vivo, filtro: ftp || telnet
       -> detecta uso de protocolos en texto claro

4. Comprobar versiones de servicios:
     Para cada puerto abierto:
     curl -v http://127.0.0.1:<puerto>
     openssl s_client -connect 127.0.0.1:<puerto>

5. Respuestas a preguntas del caso:
   - Priorizar un puerto abierto: evaluar necesidad operativa,
     version del servicio, CVEs conocidos, exposicion a red.
   - Exposicion != vulnerabilidad != explotacion:
     un puerto abierto es exposicion; requiere una falla para
     ser vulnerabilidad; y un exploit activo para ser explotacion.
{'='*65}
""")
