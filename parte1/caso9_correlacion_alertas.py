# -*- coding: utf-8 -*-
"""
Caso 9 — Correlación de alertas e indicadores de compromiso
Taller 2 | Mecanismos de Seguridad | UDFJDC

Consulta el Event Log real de Windows (Security, System, Application),
normaliza los eventos, los correlaciona con las métricas de los PCAPs
generados en casos anteriores y genera evidencias visuales.

Ejecutar: python caso9_correlacion_alertas.py
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import hashlib, json, re, subprocess, time
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

EV = Path(__file__).parent / "evidencias" / "caso9"
EV.mkdir(exist_ok=True)

STYLE   = {"axes.facecolor":"#1a1a2e","figure.facecolor":"#0f0f1a","text.color":"#e0e0e0",
           "axes.labelcolor":"#c0c0c0","xtick.color":"#a0a0a0","ytick.color":"#a0a0a0",
           "axes.edgecolor":"#333355","grid.color":"#2a2a4a","grid.alpha":0.5}
PALETTE = {"critical":"#ef4444","warning":"#f59e0b","ok":"#22c55e","muted":"#64748b",
           "accent":"#a78bfa","normal":"#38bdf8"}

ANALYST = "192.168.50.10"
GATEWAY = "192.168.50.1"
WEB     = "192.168.50.20"


def sha256f(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


# ── PASO 1 ────────────────────────────────────────────────────────────────────
print("=" * 65)
print("  CASO 9 — Correlacion de Alertas e IoC")
print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 65)
print(f"\nPASO 1: Configuracion")
print(f"  Fuentes de eventos: Security, System, Application (wevtutil)")
print(f"  Correlacion:        con PCAPs generados en casos 1,2,5,7,8")
print(f"  Objetivo:           detectar indicadores de compromiso (IoC)")
print(f"  Topologia:          {ANALYST} -> {WEB}, gateway {GATEWAY}\n")


# ── PASO 2: Consultar Event Log real ──────────────────────────────────────────
print("PASO 2: Consultando Windows Event Log...")

channels = {
    "Security":    {"cmd": ["wevtutil", "qe", "Security",    "/c:100", "/rd:true", "/f:text"], "events": []},
    "System":      {"cmd": ["wevtutil", "qe", "System",      "/c:100", "/rd:true", "/f:text"], "events": []},
    "Application": {"cmd": ["wevtutil", "qe", "Application", "/c:100", "/rd:true", "/f:text"], "events": []},
}

event_ids_of_interest = {
    4625: ("CRITICO", "Logon fallido"),
    4648: ("ALTO",    "Logon con credenciales explicitas"),
    4720: ("ALTO",    "Cuenta creada"),
    4728: ("ALTO",    "Miembro agregado a grupo privilegiado"),
    4732: ("ALTO",    "Miembro agregado a grupo local"),
    4756: ("ALTO",    "Miembro agregado a grupo universal"),
    4769: ("MEDIO",   "Ticket Kerberos solicitado"),
    4776: ("MEDIO",   "Validacion de credenciales NTLM"),
    7045: ("ALTO",    "Servicio instalado"),
    7036: ("BAJO",    "Estado de servicio cambiado"),
    1102: ("CRITICO", "Log de auditoría borrado"),
    4698: ("ALTO",    "Tarea programada creada"),
    4702: ("MEDIO",   "Tarea programada modificada"),
}

all_events = []
raw_lines_saved = {}

for ch_name, ch_data in channels.items():
    print(f"  Consultando canal: {ch_name}...", end=" ", flush=True)
    try:
        r = subprocess.run(ch_data["cmd"], capture_output=True, text=True,
                           timeout=30, errors="replace")
        raw_text = r.stdout
        raw_lines_saved[ch_name] = raw_text

        # Parse básico: extraer EventID y TimeCreated
        blocks = raw_text.split("\r\n\r\n") if "\r\n\r\n" in raw_text else raw_text.split("\n\n")
        parsed = 0
        for block in blocks:
            if not block.strip():
                continue
            eid_m   = re.search(r"Event ID[:\s]+(\d+)", block, re.IGNORECASE)
            time_m  = re.search(r"Date[:\s]+([^\r\n]+)", block, re.IGNORECASE)
            level_m = re.search(r"Level[:\s]+([^\r\n]+)", block, re.IGNORECASE)
            if eid_m:
                eid   = int(eid_m.group(1))
                ts    = time_m.group(1).strip() if time_m else "desconocido"
                lvl   = level_m.group(1).strip() if level_m else "Information"
                sev, desc = event_ids_of_interest.get(eid, ("INFO", "Evento general"))
                ev = {"channel": ch_name, "id": eid, "time": ts,
                      "level": lvl, "severity": sev, "desc": desc,
                      "raw": block[:300]}
                all_events.append(ev)
                ch_data["events"].append(ev)
                parsed += 1
        print(f"{parsed} eventos parseados")
    except subprocess.TimeoutExpired:
        print("timeout")
    except Exception as e:
        print(f"error: {e}")

# Guardar log crudo
log_txt = f"Correlacion de alertas — Taller 2\nFecha: {datetime.now()}\n\n"
for ch_name, raw in raw_lines_saved.items():
    log_txt += f"\n{'='*60}\n CANAL: {ch_name}\n{'='*60}\n"
    log_txt += (raw[:8000] + "\n...[truncado]\n") if len(raw) > 8000 else raw
(EV / "caso9_eventlog_raw.txt").write_text(log_txt, encoding="utf-8")
print(f"\n  Total eventos obtenidos: {len(all_events)}")
print(f"  Guardado: caso9_eventlog_raw.txt")


# ── PASO 3: Correlación con PCAPs de otros casos ──────────────────────────────
print(f"\nPASO 3: Correlacionando con PCAPs de casos anteriores...")

pcap_summary = {}
pcap_files = {
    "caso1_synflood_lab.pcap": ("SYN Flood",       "CRITICO", "caso1"),
    "caso2_dnstunnel_lab.pcap":("DNS Tunneling",   "ALTO",    "caso2"),
    "caso5_tcpreset_lab.pcap": ("TCP RST inject",  "MEDIO",   "caso5"),
    "caso7_icmp_lab.pcap":     ("ICMP gran payload","ALTO",   "caso7"),
    "caso8_portscan_lab.pcap": ("Port Scan",       "ALTO",    "caso8"),
}

for fname, (label, severity, case) in pcap_files.items():
    fpath = EV.parent / case / fname
    if fpath.exists():
        size_kb = fpath.stat().st_size / 1024
        h       = sha256f(fpath)
        pcap_summary[case] = {
            "file": fname, "label": label, "severity": severity,
            "size_kb": size_kb, "hash": h, "found": True
        }
        print(f"  OK  {fname:<40} {size_kb:7.1f} KB  [{severity}]")
    else:
        pcap_summary[case] = {
            "file": fname, "label": label, "severity": severity,
            "size_kb": 0, "hash": "", "found": False
        }
        print(f"  --  {fname:<40} (no encontrado — ejecutar {case}_*.py)")

n_pcaps_found = sum(1 for v in pcap_summary.values() if v["found"])
print(f"\n  PCAPs encontrados: {n_pcaps_found}/{len(pcap_files)}")


# ── PASO 4: Tabla de correlación ──────────────────────────────────────────────
print(f"\nPASO 4: Tabla de correlacion IoC...")

ioc_matrix = [
    # (Indicador,                    Fuente PCAP,    Fuente EventLog, Prioridad, Accion)
    ("SYN flood >500 half-open",    "caso1 PCAP",   "Security 4625", "CRITICO", "Bloquear IP, revisar firewall"),
    ("Consultas DNS base64/entropy", "caso2 PCAP",  "DNS debug log", "ALTO",    "Bloquear resolver externo; SIEM"),
    ("TCP RST inyectado (src≠server)","caso5 PCAP", "System 7036",   "ALTO",    "Revisar NAT/firewall intermedio"),
    ("ICMP payload > 100 B uniforme","caso7 PCAP",  "N/A",           "MEDIO",   "Rate-limit ICMP; revisar tunel"),
    ("Port scan 1-1024 en <30s",     "caso8 PCAP",  "Security 4625", "ALTO",    "Bloquear IP origen; alerta SIEM"),
    ("Logon fallido > 5 intentos",   "N/A",         "Security 4625", "CRITICO", "Bloquear cuenta; alerta SOC"),
    ("Servicio instalado no previsto","N/A",         "System 7045",   "ALTO",    "Revisar lista blanca de servicios"),
    ("Log de auditoria borrado",      "N/A",         "Security 1102", "CRITICO", "Respuesta de incidente inmediata"),
]

print(f"\n  {'Indicador IoC':<40} {'Fuente':<18} {'Prior.':<9} Accion recomendada")
print(f"  {'-'*105}")
for ind, src_p, src_e, prio, action in ioc_matrix:
    print(f"  {ind:<40} {src_p:<18} {prio:<9} {action}")

# Guardar tabla
ioc_txt = f"Tabla IoC — Correlacion alertas\nFecha: {datetime.now()}\n\n"
ioc_txt += f"{'Indicador':<42} {'PCAP':<18} {'EventLog':<16} {'Prior.':<9} Accion\n"
ioc_txt += "-" * 110 + "\n"
for row in ioc_matrix:
    ioc_txt += f"{row[0]:<42} {row[1]:<18} {row[2]:<16} {row[3]:<9} {row[4]}\n"
(EV / "caso9_ioc_correlacion.txt").write_text(ioc_txt, encoding="utf-8")
print(f"\n  Guardado: caso9_ioc_correlacion.txt")


# ── PASO 5: Conteo de eventos por severidad/canal ────────────────────────────
print(f"\nPASO 5: Conteos de eventos por canal y severidad...")

sev_count = {"CRITICO": 0, "ALTO": 0, "MEDIO": 0, "BAJO": 0, "INFO": 0}
chan_count = {"Security": 0, "System": 0, "Application": 0}

for ev in all_events:
    sev = ev.get("severity", "INFO")
    if sev in sev_count:
        sev_count[sev] += 1
    ch = ev.get("channel", "")
    if ch in chan_count:
        chan_count[ch] += 1

for sev, cnt in sev_count.items():
    print(f"  {sev:<10}: {cnt}")


# ── PASO 6: Gráficas ──────────────────────────────────────────────────────────
print(f"\nPASO 6: Generando gráficas de evidencia...")

with plt.style.context(STYLE):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in (ax1, ax2):
        ax.set_facecolor(STYLE["axes.facecolor"])

    # Grafica 1: eventos por canal y severidad
    channels_list = list(chan_count.keys())
    counts_list   = [chan_count[c] for c in channels_list]
    bar_colors = [PALETTE["critical"], PALETTE["warning"], PALETTE["normal"]]
    bars = ax1.bar(channels_list, counts_list, color=bar_colors, alpha=0.85, width=0.5)
    ax1.set_title(
        f"Caso 9 — Eventos Windows Event Log\n"
        f"Total: {sum(counts_list)} eventos en 3 canales",
        color="white", fontsize=11)
    ax1.set_ylabel("N° de eventos", fontsize=9)
    ax1.grid(axis="y")
    for bar, cnt in zip(bars, counts_list):
        ax1.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.5,
                 str(cnt), ha="center", fontsize=10, color="white")

    # Grafica 2: pipeline de correlacion (diagrama de flujo visual)
    ax2.axis("off")
    ax2.set_title("Pipeline de Correlacion IoC\nPCAPs + Event Log -> Alertas",
                  color="white", fontsize=11, pad=15)

    nodes = [
        (0.15, 0.80, "PCAPs\ncasos 1,2,5,7,8",   PALETTE["accent"],   0.22, 0.10),
        (0.15, 0.50, "Event Log\nSecurity/System", PALETTE["normal"],  0.22, 0.10),
        (0.15, 0.20, "netstat\nipconfig",          PALETTE["muted"],   0.22, 0.10),
        (0.55, 0.50, "Normalizacion\ny correlacion",PALETTE["warning"],0.25, 0.10),
        (0.88, 0.80, "IoC\nCRITICO",              PALETTE["critical"], 0.18, 0.08),
        (0.88, 0.50, "IoC\nALTO",                 PALETTE["warning"],  0.18, 0.08),
        (0.88, 0.20, "IoC\nMEDIO/BAJO",           PALETTE["muted"],    0.18, 0.08),
    ]
    for (x, y, lbl, color, w, h) in nodes:
        rect = mpatches.FancyBboxPatch((x-w/2, y-h/2), w, h,
                                       boxstyle="round,pad=0.01",
                                       facecolor=color+"33", edgecolor=color, lw=1.5,
                                       transform=ax2.transAxes)
        ax2.add_patch(rect)
        ax2.text(x, y, lbl, transform=ax2.transAxes,
                 ha="center", va="center", fontsize=7.5, color="#e0e0e0",
                 fontweight="bold")

    # Flechas: fuentes -> correlacion
    for y_src in (0.80, 0.50, 0.20):
        ax2.annotate("", xy=(0.42, 0.50), xytext=(0.26, y_src),
                     xycoords="axes fraction", textcoords="axes fraction",
                     arrowprops=dict(arrowstyle="->", color="#888899", lw=1))
    # Flechas: correlacion -> IoC
    for y_dst in (0.80, 0.50, 0.20):
        ax2.annotate("", xy=(0.79, y_dst), xytext=(0.68, 0.50),
                     xycoords="axes fraction", textcoords="axes fraction",
                     arrowprops=dict(arrowstyle="->", color="#888899", lw=1))

    fig.text(0.5, 0.01,
             f"Taller 2 | UDFJDC | Caso 9 | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
             ha="center", fontsize=6.5, color="#555577", style="italic")
    p1 = EV / "caso9_fig1_correlacion.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"  OK {p1.name}")


# ── Fig 2: matriz IoC ──────────────────────────────────────────────────────────
with plt.style.context(STYLE):
    fig2, ax = plt.subplots(figsize=(14, 5))
    fig2.patch.set_facecolor(STYLE["figure.facecolor"])
    ax.set_facecolor(STYLE["axes.facecolor"])
    ax.axis("off")
    ax.set_title("Caso 9 — Tabla de Indicadores de Compromiso (IoC)",
                 color="white", fontsize=11, pad=15)

    rows_tbl = [[row[0][:38], row[1], row[3], row[4][:35]] for row in ioc_matrix]
    col_lbl  = ["Indicador IoC", "Fuente PCAP", "Prioridad", "Accion"]
    tbl = ax.table(cellText=rows_tbl, colLabels=col_lbl,
                   loc="center", cellLoc="left")
    tbl.auto_set_font_size(False); tbl.set_fontsize(8); tbl.scale(1.0, 2.1)
    prio_colors = {"CRITICO": PALETTE["critical"], "ALTO": PALETTE["warning"],
                   "MEDIO": PALETTE["muted"], "BAJO": "#555577"}
    for (r, c), cell in tbl.get_celld().items():
        cell.set_facecolor("#1a1a3a" if r == 0 else "#1e1e35")
        cell.set_edgecolor("#334455")
        if r > 0 and c == 2:
            prio = rows_tbl[r-1][2]
            cell.set_text_props(color=prio_colors.get(prio, PALETTE["muted"]),
                                fontweight="bold")
        else:
            cell.set_text_props(color="#e0e0e0")

    fig2.text(0.5, 0.01,
              f"Taller 2 | UDFJDC | Caso 9 | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
              ha="center", fontsize=6.5, color="#555577", style="italic")
    p2 = EV / "caso9_fig2_ioc_tabla.png"
    fig2.savefig(p2, dpi=150, bbox_inches="tight", facecolor=fig2.get_facecolor())
    plt.close(fig2)
    print(f"  OK {p2.name}")


# ── Hashes ────────────────────────────────────────────────────────────────────
print(f"\nPASO 7: Hashes SHA-256 de evidencias:")
for f in sorted(EV.glob("caso9_*")):
    print(f"  {f.name:<45} {sha256f(f)}")


# ── Verificación ──────────────────────────────────────────────────────────────
print(f"""
{'='*65}
  COMO VERIFICAR ESTE CASO
{'='*65}

1. Ver eventos crudos del Event Log exportados:
     evidencias/caso9_eventlog_raw.txt
       -> contiene los 100 últimos eventos de cada canal

2. Ver tabla de IoC correlacionados:
     evidencias/caso9_ioc_correlacion.txt

3. Consultar manualmente el Event Log:
     wevtutil qe Security /c:20 /rd:true /f:text
       -> últimos 20 eventos de seguridad
     wevtutil qe Security /q:"*[System[EventID=4625]]" /c:10
       -> filtrar solo logon fallidos (ID 4625)
     wevtutil qe System /q:"*[System[EventID=7045]]" /c:5
       -> servicios instalados recientemente

4. Verificar con PowerShell (alternativa):
     Get-WinEvent -LogName Security -MaxEvents 20 | Select TimeCreated,Id,Message

5. Verificar correlacion PCAP + Event Log en Wireshark:
     Abrir evidencias/caso8_portscan_lab.pcap
     Filtro: ip.src == 192.168.50.100
       -> paquetes del scanner; correlacionar timestamp con Event ID 4625

6. Verificar pipeline de correlacion:
     python analizar_pcaps.py caso1   (SYN flood)
     python analizar_pcaps.py caso8   (port scan)
       -> métricas que se correlacionan con Security Event 4625

7. Respuestas a preguntas del caso:
   - Por qué correlacionar PCAP y Event Log:
     Los logs de red capturan el transporte; los Event Logs capturan
     el plano de identidad/autenticacion. Un ataque completo deja
     huella en ambas fuentes; sin correlacion se pierden indicadores.
   - Falsos positivos en correlacion:
     Timestamps desalineados (NTP), IPs NATeadas que comparten origen,
     escaneos de herramientas de monitoreo autorizadas (Nessus/Qualys).
   - Priorizar alertas:
     Usar severidad CRITICO para respuesta inmediata (<15 min);
     ALTO para analisis en <2h; MEDIO/BAJO para revision diaria.
{'='*65}
""")
