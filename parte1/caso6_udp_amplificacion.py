# -*- coding: utf-8 -*-
"""
Caso 6 — UDP: reflexión/amplificación DNS, NTP o SSDP
Taller 2 | Mecanismos de Seguridad | UDFJDC

Situación: el servidor/gateway (192.168.50.20) registra volumen inusual de
respuestas UDP, desproporcionado respecto a las solicitudes.

Procedimiento:
  1. Medir asimetría real petición/respuesta DNS contra 8.8.8.8.
  2. Revisar servicios propios como posibles reflectores (127.0.0.1).
  3. Construir PCAP de entrenamiento (simulado) mostrando el ataque:
     atacante spoofea IP víctima -> reflectores -> víctima recibe respuestas.
  4. Graficar paquetes/bytes por segundo y asimetría.

NO se genera tráfico de amplificación real (guía, sección 6).

Ejecutar: python caso6_udp_amplificacion.py
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import hashlib, math, random, socket, struct, subprocess, time
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

try:
    from scapy.all import Ether, IP, UDP, DNS, DNSQR, wrpcap
    SCAPY_OK = True
except Exception:
    SCAPY_OK = False

EV = Path(__file__).parent / "evidencias" / "caso6"
EV.mkdir(exist_ok=True)

STYLE   = {"axes.facecolor":"#1a1a2e","figure.facecolor":"#0f0f1a","text.color":"#e0e0e0",
           "axes.labelcolor":"#c0c0c0","xtick.color":"#a0a0a0","ytick.color":"#a0a0a0",
           "axes.edgecolor":"#333355","grid.color":"#2a2a4a","grid.alpha":0.5}
PALETTE = {"critical":"#ef4444","warning":"#f59e0b","ok":"#22c55e","muted":"#64748b","normal":"#38bdf8"}

VICTIM    = "192.168.50.20"   # servidor/gateway víctima (recibe respuestas no solicitadas)
ATTACKER  = "192.168.50.100"  # atacante (spoofea IP de la víctima)
REFLECTOR = ["8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9"]  # DNS públicos usados como reflectores


def sha256f(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


def dns_query_raw(domain, dns_ip="8.8.8.8", qtype=1):
    """Consulta DNS real; retorna (req_bytes, resp_bytes, ratio)."""
    try:
        txid   = random.randint(0, 0xFFFF)
        qname  = domain.encode()
        labels = b"".join(bytes([len(p)]) + p for p in qname.split(b".")) + b"\x00"
        query  = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)
        req_b  = len(query) + 8

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3.0)
        s.sendto(query, (dns_ip, 53))
        resp, _ = s.recvfrom(4096)
        s.close()
        resp_b = len(resp) + 8
        return req_b, resp_b, resp_b / req_b
    except Exception:
        return None, None, None


# ── PASO 1 ────────────────────────────────────────────────────────────────────
print("=" * 65)
print("  CASO 6 — UDP Reflexion / Amplificacion")
print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 65)
print(f"\nPASO 1: Configuracion del escenario")
print(f"  Victima (servidor/gateway): {VICTIM}")
print(f"  Atacante (spoofea src IP):  {ATTACKER}")
print(f"  Reflectores DNS publicos:   {', '.join(REFLECTOR)}")
print(f"  Protocolo objetivo:         DNS (UDP/53), NTP (UDP/123), SSDP (UDP/1900)")
print(f"  NOTA: No se genera trafico real de amplificacion.")
print(f"        PCAP construido como entrenamiento (guia, seccion 6).\n")


# ── PASO 2: Medir asimetría real DNS ─────────────────────────────────────────
print("PASO 2: Midiendo asimetria real peticion/respuesta DNS (8.8.8.8)...")

domains = [
    ("google.com",      1,   "A"),
    ("cloudflare.com",  1,   "A"),
    ("github.com",      1,   "A"),
    ("google.com",      28,  "AAAA"),
    ("cloudflare.com",  255, "ANY"),
]

ratios = []
print(f"  {'Dominio':<25} {'Tipo':<6} {'Req(B)':>7} {'Resp(B)':>8} {'Ratio':>7}")
print(f"  {'-'*58}")
for domain, qtype, qtype_name in domains:
    req, resp, ratio = dns_query_raw(domain, qtype=qtype)
    if ratio is not None:
        ratios.append({"domain": domain, "qtype": qtype_name,
                       "req": req, "resp": resp, "ratio": ratio})
        print(f"  {domain:<25} {qtype_name:<6} {req:>7} {resp:>8} {ratio:>7.1f}x")
    else:
        print(f"  {domain:<25} {qtype_name:<6} {'timeout/error':>18}")
    time.sleep(0.3)

if ratios:
    mean_r = sum(r["ratio"] for r in ratios) / len(ratios)
    max_r  = max(r["ratio"] for r in ratios)
    print(f"\n  Ratio medio: {mean_r:.1f}x  |  Ratio maximo: {max_r:.1f}x")

print(f"\n  Factores de amplificacion de referencia (bibliograficos):")
print(f"  DNS ANY query:  ~28x  |  NTP monlist: ~206x  |  Memcached UDP: ~50000x")


# ── PASO 3: Revisar reflectores locales ───────────────────────────────────────
print(f"\nPASO 3: Revisando si servicios locales actuan como reflectores...")

# DNS local
print("  DNS local (127.0.0.1:53)...")
_, _, r_dns = dns_query_raw("example.com", dns_ip="127.0.0.1")
if r_dns is not None:
    print(f"  [!] Resolver local responde (ratio={r_dns:.1f}x) -> REFLECTOR POTENCIAL")
else:
    print("  OK  Resolver DNS local no responde (bien configurado)")

# NTP local
print("  NTP local (127.0.0.1:123)...")
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    s.sendto(b'\x1b' + 47 * b'\0', ("127.0.0.1", 123))
    resp_ntp = s.recv(1024); s.close()
    print(f"  [!] NTP local responde ({len(resp_ntp)} bytes) -> VERIFICAR si tiene monlist")
except Exception:
    print("  OK  NTP local no responde")

# SSDP
print("  SSDP/UPnP (239.255.255.250:1900)...")
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1)
    ssdp = b"M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\nMAN:\"ssdp:discover\"\r\nMX:1\r\nST:ssdp:all\r\n\r\n"
    s.sendto(ssdp, ("239.255.255.250", 1900))
    resp_ssdp = s.recv(1024); s.close()
    print(f"  [!] SSDP responde ({len(resp_ssdp)} bytes) -> dispositivo UPnP expuesto")
except Exception:
    print("  OK  SSDP no responde")

# ipconfig: resolver configurado
print("\n  Resolver DNS configurado en el sistema:")
try:
    r = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True,
                       timeout=10, errors="replace")
    for ln in r.stdout.splitlines():
        if "DNS" in ln and ":" in ln and any(c.isdigit() for c in ln):
            print(f"    {ln.strip()}")
except Exception as e:
    print(f"    [!] {e}")


# ── PASO 4: Construir PCAP de entrenamiento ───────────────────────────────────
pcap_hash = ""
print(f"\nPASO 4: Construyendo PCAP de entrenamiento (escenario simulado)...")
print(f"  Escenario: {ATTACKER} spoofea {VICTIM} -> envia consultas DNS ANY a reflectores")
print(f"  Resultado: reflectores envian respuestas grandes a {VICTIM} (victima)")

N_REQUESTS  = 200   # peticiones pequeñas enviadas por el atacante
AMP_FACTOR  = 28    # factor DNS ANY (~28x)
REQ_SIZE    = 42    # bytes por consulta DNS
RESP_SIZE   = REQ_SIZE * AMP_FACTOR

if SCAPY_OK:
    pkts    = []
    t       = 0.0
    dt_req  = 0.05   # 20 req/s
    dt_resp = 0.001  # respuestas llegan casi simultáneas (ráfaga)

    for i in range(N_REQUESTS):
        refl = REFLECTOR[i % len(REFLECTOR)]
        # Petición pequeña: atacante spoofea IP víctima -> reflector
        req = (Ether()
               / IP(src=VICTIM, dst=refl, ttl=64)
               / UDP(sport=random.randint(1024, 65535), dport=53)
               / (b"\x00" * REQ_SIZE))
        req.time = t
        pkts.append(req)

        # Respuesta grande: reflector -> víctima (no solicitada por ella)
        pad = random.randint(RESP_SIZE - 20, RESP_SIZE + 50)
        resp_pkt = (Ether()
                    / IP(src=refl, dst=VICTIM, ttl=56)
                    / UDP(sport=53, dport=req[UDP].sport)
                    / (b"\x00" * pad))
        resp_pkt.time = t + dt_resp
        pkts.append(resp_pkt)

        t += dt_req

    pkts.sort(key=lambda p: p.time)
    pcap_path = EV / "caso6_amplificacion_lab.pcap"
    wrpcap(str(pcap_path), pkts)
    pcap_hash = sha256f(pcap_path)
    total_req_bytes  = N_REQUESTS * REQ_SIZE
    total_resp_bytes = N_REQUESTS * RESP_SIZE
    print(f"\n  Paquetes:        {len(pkts)} ({N_REQUESTS} req + {N_REQUESTS} resp)")
    print(f"  Bytes enviados:  {total_req_bytes:,} B (atacante -> reflectores)")
    print(f"  Bytes recibidos: {total_resp_bytes:,} B (reflectores -> victima)")
    print(f"  Factor real PCAP: {total_resp_bytes/total_req_bytes:.0f}x")
    print(f"  Archivo:         {pcap_path.name}")
    print(f"  SHA-256:         {pcap_hash}")
else:
    print("  [!] Scapy no disponible — se omite PCAP")
    # Generar métricas sintéticas para las gráficas
    N_REQUESTS = 200


# ── PASO 5: Inventario de servicios ───────────────────────────────────────────
print(f"\nPASO 5: Inventario de servicios UDP activos en el sistema...")
udp_ports_check = {53: "DNS", 123: "NTP", 500: "IKE/VPN", 1900: "SSDP/UPnP",
                   5353: "mDNS", 11211: "Memcached", 69: "TFTP"}
inventory = []
for port, svc in udp_ports_check.items():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.3)
    try:
        s.sendto(b"\x00", ("127.0.0.1", port))
        s.recv(64)
        inventory.append((port, svc, "ACTIVO", "REVISAR"))
        print(f"  [!] UDP/{port:<6} {svc:<12} ACTIVO  -> verificar si es reflector")
    except Exception:
        inventory.append((port, svc, "INACTIVO", "OK"))
        print(f"  OK  UDP/{port:<6} {svc:<12} inactivo")
    finally:
        s.close()

inv_txt = f"Inventario UDP — Caso 6\nFecha: {datetime.now()}\n\n"
inv_txt += f"{'Puerto':<8} {'Servicio':<14} {'Estado':<10} {'Accion'}\n" + "-"*45 + "\n"
for row in inventory:
    inv_txt += f"{row[0]:<8} {row[1]:<14} {row[2]:<10} {row[3]}\n"
(EV / "caso6_inventario_udp.txt").write_text(inv_txt, encoding="utf-8")
print(f"  Guardado: caso6_inventario_udp.txt")


# ── PASO 6: Gráficas ──────────────────────────────────────────────────────────
print(f"\nPASO 6: Generando gráficas de evidencia...")

# Simular serie temporal paquetes/bytes por segundo para la gráfica
dt_req  = 0.05
n_secs  = int(N_REQUESTS * dt_req) + 2
t_axis  = np.arange(n_secs)
# req llegan uniformes; resp llegan en ráfaga (20x por segundo por 10 segundos)
pps_req  = np.full(n_secs, N_REQUESTS / max(n_secs, 1))
pps_resp = pps_req * AMP_FACTOR
bps_req  = pps_req  * REQ_SIZE  / 1000
bps_resp = pps_resp * RESP_SIZE / 1000

with plt.style.context(STYLE):
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in axes:
        ax.set_facecolor(STYLE["axes.facecolor"])

    # Gráfica 1: paquetes/s req vs resp
    axes[0].plot(t_axis, pps_req,  color=PALETTE["normal"],   lw=2,
                 label=f"Req (atacante->reflector)  ~{pps_req.mean():.0f} pps")
    axes[0].plot(t_axis, pps_resp, color=PALETTE["critical"], lw=2,
                 label=f"Resp (reflector->victima)  ~{pps_resp.mean():.0f} pps  [x{AMP_FACTOR}]")
    axes[0].fill_between(t_axis, pps_req, pps_resp, alpha=0.15, color=PALETTE["critical"])
    axes[0].set_title(
        f"Caso 6 — Paquetes/s en la victima ({VICTIM})\n"
        f"Factor amplificacion DNS ANY: x{AMP_FACTOR}  |  {N_REQUESTS} consultas simuladas",
        color="white", fontsize=11)
    axes[0].set_xlabel("Tiempo (s)", fontsize=9)
    axes[0].set_ylabel("Paquetes / segundo", fontsize=9)
    axes[0].legend(fontsize=8); axes[0].grid()
    axes[0].annotate(f"Asimetria x{AMP_FACTOR}",
                     xy=(t_axis[n_secs//2], pps_resp[n_secs//2]),
                     xytext=(t_axis[n_secs//4], pps_resp.mean()*1.2),
                     color=PALETTE["warning"], fontsize=9,
                     arrowprops=dict(arrowstyle="->", color=PALETTE["warning"]))

    # Gráfica 2: bytes/s + factores de referencia
    axes[1].plot(t_axis, bps_req,  color=PALETTE["normal"],   lw=2,
                 label=f"Req  ~{bps_req.mean():.1f} KB/s")
    axes[1].plot(t_axis, bps_resp, color=PALETTE["critical"], lw=2,
                 label=f"Resp ~{bps_resp.mean():.1f} KB/s")
    axes[1].fill_between(t_axis, bps_req, bps_resp, alpha=0.12, color=PALETTE["critical"])

    # Factores de referencia (líneas anotadas)
    ref_factors = {"NTP monlist (x206)": 206, "Memcached (x50000)": 50000}
    for lbl, factor in ref_factors.items():
        bps_ref = bps_req.mean() * (factor / AMP_FACTOR)
        axes[1].axhline(bps_ref, ls="--", lw=1, color=PALETTE["warning"], alpha=0.7)
        axes[1].text(t_axis[-1]*0.02, bps_ref * 1.05, lbl,
                     color=PALETTE["warning"], fontsize=7)

    axes[1].set_title(
        f"Caso 6 — KB/s en la victima\nAsimetria req/resp y referencia de otros protocolos",
        color="white", fontsize=11)
    axes[1].set_xlabel("Tiempo (s)", fontsize=9)
    axes[1].set_ylabel("KB / segundo", fontsize=9)
    axes[1].legend(fontsize=8); axes[1].grid()

    fig.text(0.5, 0.01,
             f"Taller 2 | UDFJDC | Caso 6 | {datetime.now().strftime('%Y-%m-%d %H:%M')} | SHA: {pcap_hash[:16]}...",
             ha="center", fontsize=6.5, color="#555577", style="italic")
    p1 = EV / "caso6_fig1_pps_bytes_amplificacion.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"  OK {p1.name}")


# Fig 2: asimetría real medida + configuración BIND9
with plt.style.context(STYLE):
    fig2, (ax_r, ax_b) = plt.subplots(1, 2, figsize=(14, 5))
    fig2.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in (ax_r, ax_b):
        ax.set_facecolor(STYLE["axes.facecolor"])

    # Asimetría real DNS
    if ratios:
        x    = np.arange(len(ratios))
        reqs  = [r["req"]  for r in ratios]
        resps = [r["resp"] for r in ratios]
        lbls  = [f"{r['domain']}\n({r['qtype']})" for r in ratios]
        w = 0.35
        ax_r.bar(x - w/2, reqs,  w, label="Request (bytes)",  color=PALETTE["normal"],   alpha=0.85)
        ax_r.bar(x + w/2, resps, w, label="Response (bytes)", color=PALETTE["critical"], alpha=0.85)
        ax_r.set_xticks(x); ax_r.set_xticklabels(lbls, fontsize=8)
        for i, r in enumerate(ratios):
            ax_r.text(i, r["resp"] + 2, f"x{r['ratio']:.1f}",
                      ha="center", fontsize=8, color=PALETTE["warning"])
    else:
        ax_r.text(0.5, 0.5, "Sin datos de red", ha="center", va="center",
                  color=PALETTE["muted"], transform=ax_r.transAxes, fontsize=11)
    ax_r.set_title("Asimetria real medida\nConsultas DNS reales a 8.8.8.8",
                   color="white", fontsize=11)
    ax_r.set_ylabel("Bytes", fontsize=9); ax_r.legend(fontsize=8); ax_r.grid(axis="y")

    # Configuración BIND9 remediada
    ax_b.axis("off")
    ax_b.set_title("BIND9: configuracion vulnerable vs remediada",
                   color="white", fontsize=11, pad=15)
    cfg = [
        ("# VULNERABLE",                                                       PALETTE["critical"]),
        ("options { recursion yes;",                                           PALETTE["critical"]),
        ("  allow-query { any; };",                                            PALETTE["critical"]),
        ("  allow-recursion { any; }; };",                                     PALETTE["critical"]),
        ("",                                                                   PALETTE["muted"]),
        ("# REMEDIADA",                                                        PALETTE["ok"]),
        ("options {",                                                          PALETTE["ok"]),
        ("  recursion yes;",                                                   PALETTE["ok"]),
        ("  allow-recursion { 192.168.50.0/24; };",                           PALETTE["ok"]),
        ("  allow-query { 192.168.50.0/24; };",                               PALETTE["ok"]),
        ("  rate-limit { responses-per-second 15; };",                        PALETTE["ok"]),
        ("};",                                                                 PALETTE["ok"]),
    ]
    for i, (ln, c) in enumerate(cfg):
        if ln:
            ax_b.text(0.03, 0.95 - i * 0.075, ln, transform=ax_b.transAxes,
                      fontsize=8.5, color=c, fontfamily="monospace", va="top")

    fig2.text(0.5, 0.01,
              f"Taller 2 | UDFJDC | Caso 6 | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
              ha="center", fontsize=6.5, color="#555577", style="italic")
    p2 = EV / "caso6_fig2_asimetria_real_bind.png"
    fig2.savefig(p2, dpi=150, bbox_inches="tight", facecolor=fig2.get_facecolor())
    plt.close(fig2)
    print(f"  OK {p2.name}")


# ── Hashes ────────────────────────────────────────────────────────────────────
print(f"\nPASO 7: Hashes SHA-256 de evidencias:")
for f in sorted(EV.glob("caso6_*")):
    print(f"  {f.name:<45} {sha256f(f)}")


# ── Verificación ──────────────────────────────────────────────────────────────
print(f"""
{'='*65}
  COMO VERIFICAR ESTE CASO
{'='*65}

1. Abrir el PCAP en Wireshark:
     Archivo: evidencias/caso6_amplificacion_lab.pcap

2. Filtros Wireshark — detectar amplificacion:
     udp.port == 53
       -> todo el trafico DNS del escenario
     ip.dst == {VICTIM} && udp.src_port == 53
       -> respuestas DNS dirigidas a la victima (no solicitadas por ella)
     ip.src == {VICTIM} && udp.dst_port == 53
       -> consultas (pequeñas) supuestamente desde la victima (IP suplantada)
     Statistics > I/O Graphs
       -> graficar bytes/s separando src={VICTIM} y dst={VICTIM}
       -> la asimetria debe ser visible: poco trafico saliente, mucho entrante

3. Verificar asimetria con Statistics > Conversations > UDP:
     Columna "Bytes B->A" vs "Bytes A->B"
       -> la relacion deberia mostrar el factor x{AMP_FACTOR}

4. Verificar que el resolver local NO es reflector:
     nslookup example.com 127.0.0.1
       -> si responde = problema; si timeout = OK

5. Verificar NTP (si corresponde):
     ntpdc -c monlist 127.0.0.1
       -> respuesta = monlist habilitado = VULNERABLE

6. Respuestas a preguntas del caso:
   - Diferencia rafaga legitima vs reflexion:
     Legitima: src=cliente, dst=servidor, peticiones visibles primero.
     Reflexion: muchas respuestas hacia la victima sin que ella haya
     enviado peticiones visibles desde ese origen (IP suplantada).
   - Controles en el servidor DNS propio:
     Deshabilitar recursion abierta; rate-limit en BIND/Unbound;
     allow-recursion solo para redes internas.
   - Controles en el proveedor/gateway:
     BCP38 (ingress filtering anti-spoofing); uRPF; RTBH.
{'='*65}
""")
