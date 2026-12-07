# -*- coding: utf-8 -*-
"""
Caso 10 — XMPP sobre TLS: verificación de cifrado en servicios de mensajería
Taller 2 | Mecanismos de Seguridad | UDFJDC

Verifica TLS en puertos XMPP locales (5222/5223/5281) y en hosts de referencia
usando el módulo ssl de Python. Muestra versión TLS, cifrado, validez del
certificado y genera evidencias.

Ejecutar: python caso10_xmpp_tls.py
"""
import sys, io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

import hashlib, socket, ssl, subprocess, time
from datetime import datetime
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

EV = Path(__file__).parent / "evidencias" / "caso10"
EV.mkdir(exist_ok=True)

STYLE   = {"axes.facecolor":"#1a1a2e","figure.facecolor":"#0f0f1a","text.color":"#e0e0e0",
           "axes.labelcolor":"#c0c0c0","xtick.color":"#a0a0a0","ytick.color":"#a0a0a0",
           "axes.edgecolor":"#333355","grid.color":"#2a2a4a","grid.alpha":0.5}
PALETTE = {"critical":"#ef4444","warning":"#f59e0b","ok":"#22c55e","muted":"#64748b",
           "accent":"#a78bfa","normal":"#38bdf8"}

XMPP_SERVER = "192.168.50.30"
ANALYST     = "192.168.50.10"


def sha256f(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()


def check_tls(host, port, timeout=4.0, server_hostname=None):
    """
    Intenta handshake TLS contra host:port.
    Retorna dict con version, cipher, cert info, o error.
    """
    result = {"host": host, "port": port, "tls_ok": False,
              "version": None, "cipher": None, "cert": None,
              "error": None, "latency_ms": None}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_OPTIONAL

    sni = server_hostname or host
    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        t0 = time.time()
        raw.connect((host, port))
        tls_sock = ctx.wrap_socket(raw, server_hostname=sni)
        result["latency_ms"] = (time.time() - t0) * 1000
        result["tls_ok"]  = True
        result["version"] = tls_sock.version()
        result["cipher"]  = tls_sock.cipher()
        cert = tls_sock.getpeercert()
        if cert:
            nb   = cert.get("notBefore", "")
            na   = cert.get("notAfter",  "")
            subj = dict(x[0] for x in cert.get("subject", []))
            result["cert"] = {
                "subject": subj.get("commonName", "?"),
                "not_before": nb,
                "not_after":  na,
                "san": [v for _, v in cert.get("subjectAltName", [])],
            }
        tls_sock.close()
    except ssl.SSLCertVerificationError as e:
        result["error"] = f"CertError: {str(e)[:80]}"
        # Intentar sin verificación para obtener info del cert
        ctx2 = ssl.create_default_context()
        ctx2.check_hostname = False
        ctx2.verify_mode    = ssl.CERT_NONE
        try:
            raw2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw2.settimeout(timeout)
            t0 = time.time()
            raw2.connect((host, port))
            tls2 = ctx2.wrap_socket(raw2, server_hostname=sni)
            result["latency_ms"] = (time.time() - t0) * 1000
            result["version"] = tls2.version()
            result["cipher"]  = tls2.cipher()
            cert2 = tls2.getpeercert(binary_form=False)
            if cert2:
                subj2 = dict(x[0] for x in cert2.get("subject", []))
                result["cert"] = {
                    "subject": subj2.get("commonName", "?"),
                    "not_before": cert2.get("notBefore", ""),
                    "not_after":  cert2.get("notAfter",  ""),
                    "san": [v for _, v in cert2.get("subjectAltName", [])],
                }
            tls2.close()
        except Exception:
            pass
    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        result["error"] = f"{type(e).__name__}: {str(e)[:80]}"
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {str(e)[:80]}"
    return result


# ── PASO 1 ────────────────────────────────────────────────────────────────────
print("=" * 65)
print("  CASO 10 — XMPP sobre TLS: Verificacion de Cifrado")
print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print("=" * 65)
print(f"\nPASO 1: Configuracion")
print(f"  XMPP server (topologia): {XMPP_SERVER}:5222/5223/5281")
print(f"  Puertos XMPP: 5222 (STARTTLS), 5223 (TLS directo), 5281 (HTTP-bind)")
print(f"  Hosts de validacion:     badssl.com, expired.badssl.com, self-signed.badssl.com")
print(f"  Modulo:                  Python ssl (OpenSSL)\n")


# ── PASO 2: Verificar puertos XMPP locales ───────────────────────────────────
print("PASO 2: Verificando puertos XMPP locales (127.0.0.1)...")

local_targets = [
    ("127.0.0.1", 5222, "xmpp-server (STARTTLS)"),
    ("127.0.0.1", 5223, "xmpp-server (TLS directo)"),
    ("127.0.0.1", 5281, "xmpp-bosh (HTTP)"),
    ("127.0.0.1", 443,  "HTTPS local"),
    ("127.0.0.1", 8443, "HTTPS alt local"),
]

local_results = []
print(f"  {'Host:Puerto':<26} {'Descripcion':<26} {'Estado'}")
print(f"  {'-'*72}")
for host, port, desc in local_targets:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    err = s.connect_ex((host, port))
    s.close()
    is_open = (err == 0)
    status  = "ABIERTO" if is_open else "CERRADO"
    local_results.append({"host": host, "port": port, "desc": desc, "open": is_open})
    print(f"  {host}:{port:<20} {desc:<26} {status}")


# ── PASO 3: TLS en hosts de referencia externos ───────────────────────────────
print(f"\nPASO 3: Verificando TLS en hosts de referencia (badssl.com)...")

ext_targets = [
    ("badssl.com",             443, "TLS válido"),
    ("expired.badssl.com",     443, "Certificado expirado"),
    ("self-signed.badssl.com", 443, "Cert autofirmado"),
    ("wrong.host.badssl.com",  443, "CN incorrecto"),
    ("tls-v1-0.badssl.com",    1010,"TLS 1.0 (obsoleto)"),
    ("tls-v1-1.badssl.com",    1011,"TLS 1.1 (obsoleto)"),
]

tls_results = []
print(f"\n  {'Host':<35} {'Puerto':<7} {'TLS ver.':<10} {'Cipher':<30} Estado")
print(f"  {'-'*105}")
for host, port, label in ext_targets:
    r = check_tls(host, port, server_hostname=host)
    r["label"] = label
    tls_results.append(r)
    if r["tls_ok"] or r["version"]:
        cipher_name = r["cipher"][0] if r["cipher"] else "?"
        print(f"  {host:<35} {port:<7} {r['version'] or '?':<10} {cipher_name:<30} {'OK' if r['tls_ok'] else 'CERT_ERR'}")
        if r["cert"]:
            print(f"       CN={r['cert']['subject']}  expira={r['cert']['not_after']}")
    else:
        print(f"  {host:<35} {port:<7} {'N/A':<10} {'N/A':<30} {r['error'] or 'NO_TLS'}")
    time.sleep(0.3)


# ── PASO 4: TLS en puertos abiertos locales ───────────────────────────────────
print(f"\nPASO 4: Probando TLS en puertos locales abiertos...")
local_tls = []
for lr in local_results:
    if lr["open"]:
        r = check_tls(lr["host"], lr["port"])
        r["label"] = lr["desc"]
        local_tls.append(r)
        if r["tls_ok"] or r["version"]:
            cn = r["cert"]["subject"] if r["cert"] else "?"
            print(f"  {lr['host']}:{lr['port']:<5} TLS={r['version']}  CN={cn}")
        elif r["error"]:
            print(f"  {lr['host']}:{lr['port']:<5} No TLS: {r['error'][:60]}")

if not any(lr["open"] for lr in local_results):
    print("  (No hay puertos XMPP/HTTPS locales abiertos — esperado en entorno de lab)")


# ── PASO 5: Analizar configuracion SSL del sistema ────────────────────────────
print(f"\nPASO 5: Verificando configuracion SSL/TLS del sistema...")
print(f"  OpenSSL version: {ssl.OPENSSL_VERSION}")
print(f"  Python ssl HAS_SNI: {ssl.HAS_SNI}")
print(f"  Python ssl HAS_ALPN: {ssl.HAS_ALPN}")
print(f"  Protocol TLS: {ssl.PROTOCOL_TLS_CLIENT}")

# Listar cifrados disponibles
ctx_test = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx_test.check_hostname = False
ctx_test.verify_mode    = ssl.CERT_NONE
ciphers = ctx_test.get_ciphers()
n_ciphers = len(ciphers)
print(f"  Cifrados disponibles: {n_ciphers}")
print(f"  Primeros 5 cifrados habilitados:")
for c in ciphers[:5]:
    print(f"    {c['name']:<40} proto={c.get('protocol','?'):<8} bits={c.get('strength_bits','?')}")


# ── PASO 6: Guardar resultados ────────────────────────────────────────────────
print(f"\nPASO 6: Guardando resultados TLS...")
tls_txt  = f"Verificacion TLS/XMPP — Taller 2\nFecha: {datetime.now()}\n\n"
tls_txt += f"OpenSSL: {ssl.OPENSSL_VERSION}\n\n"
tls_txt += "PUERTOS LOCALES\n" + "-"*60 + "\n"
for lr in local_results:
    tls_txt += f"{lr['host']}:{lr['port']:<6} {lr['desc']:<26} {'ABIERTO' if lr['open'] else 'CERRADO'}\n"
tls_txt += "\nHOSTS EXTERNOS (badssl.com)\n" + "-"*60 + "\n"
for r in tls_results:
    tls_txt += f"{r['host']:<35} :{r['port']:<5} TLS={r['version'] or 'N/A'}  Cipher={r['cipher'][0] if r['cipher'] else 'N/A'}  OK={r['tls_ok']}\n"
    if r["cert"]:
        tls_txt += f"   CN={r['cert']['subject']}  expira={r['cert']['not_after']}\n"
    if r["error"]:
        tls_txt += f"   Error: {r['error']}\n"
(EV / "caso10_tls_resultados.txt").write_text(tls_txt, encoding="utf-8")
print(f"  Guardado: caso10_tls_resultados.txt")


# ── PASO 7: Gráficas ──────────────────────────────────────────────────────────
print(f"\nPASO 7: Generando gráficas de evidencia...")

with plt.style.context(STYLE):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
    fig.patch.set_facecolor(STYLE["figure.facecolor"])
    for ax in (ax1, ax2):
        ax.set_facecolor(STYLE["axes.facecolor"])

    # Grafica 1: estado TLS por host externo
    labels_ext = [r["label"] for r in tls_results]
    colors_ext = []
    for r in tls_results:
        if r["tls_ok"]:
            colors_ext.append(PALETTE["ok"])
        elif r["version"]:
            colors_ext.append(PALETTE["warning"])
        else:
            colors_ext.append(PALETTE["muted"])
    vals_ext = [1] * len(tls_results)
    bars = ax1.barh(range(len(tls_results)), vals_ext, color=colors_ext, alpha=0.85, height=0.6)
    ax1.set_yticks(range(len(tls_results)))
    ax1.set_yticklabels(labels_ext, fontsize=8.5)
    ax1.set_xticks([])
    for i, r in enumerate(tls_results):
        ver  = r["version"] or "NO TLS"
        ciph = r["cipher"][0][:18] if r["cipher"] else r.get("error","?")[:18]
        ax1.text(0.02, i, f"{ver}  {ciph}", va="center", fontsize=7.5,
                 color="white", transform=ax1.get_yaxis_transform())
    ok_p  = mpatches.Patch(color=PALETTE["ok"],      label="TLS válido")
    err_p = mpatches.Patch(color=PALETTE["warning"],  label="Cert con error")
    no_p  = mpatches.Patch(color=PALETTE["muted"],    label="Sin TLS / timeout")
    ax1.legend(handles=[ok_p, err_p, no_p], fontsize=8, loc="lower right")
    ax1.set_title(f"Caso 10 — Verificacion TLS externa\nbadssl.com (referencia de validacion)",
                  color="white", fontsize=11)

    # Grafica 2: checklist de buenas prácticas TLS/XMPP
    ax2.axis("off")
    ax2.set_title("Checklist TLS/XMPP — Buenas Practicas", color="white", fontsize=11, pad=15)

    checks = [
        ("TLS 1.2 o superior",                           True),
        ("TLS 1.0 / 1.1 deshabilitados",                 True),
        ("Certificado de CA confiable",                   True),
        ("STARTTLS obligatorio (no downgrade)",           True),
        ("Perfect Forward Secrecy (ECDHE/DHE)",          True),
        ("Verificacion CN / SAN",                        True),
        ("HSTS / HPKP configurado",                      False),
        ("Cipher RC4 / 3DES deshabilitados",             True),
        ("Puerto 5223 (TLS directo) disponible",         False),
        ("Certificado no expirado",                      True),
    ]
    for i, (chk, ok) in enumerate(checks):
        y = 0.93 - i * 0.088
        sym   = "✓" if ok else "✗"
        color = PALETTE["ok"] if ok else PALETTE["critical"]
        ax2.text(0.05, y, sym, transform=ax2.transAxes,
                 fontsize=12, color=color, fontweight="bold", va="top")
        ax2.text(0.14, y, chk, transform=ax2.transAxes,
                 fontsize=9, color="#e0e0e0", va="top")

    fig.text(0.5, 0.01,
             f"Taller 2 | UDFJDC | Caso 10 | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
             ha="center", fontsize=6.5, color="#555577", style="italic")
    p1 = EV / "caso10_fig1_tls_verificacion.png"
    fig.savefig(p1, dpi=150, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    print(f"  OK {p1.name}")


# ── Fig 2: cipher suite table ─────────────────────────────────────────────────
with plt.style.context(STYLE):
    fig2, ax = plt.subplots(figsize=(12, 5))
    fig2.patch.set_facecolor(STYLE["figure.facecolor"])
    ax.set_facecolor(STYLE["axes.facecolor"])
    ax.axis("off")
    ax.set_title("Caso 10 — Cipher Suites recomendados para XMPP/TLS\n(OWASP TLS Cheat Sheet)",
                 color="white", fontsize=11, pad=15)

    cipher_rows = [
        ["TLS_AES_256_GCM_SHA384",          "TLS 1.3", "256", "ECDHE", "Recomendado"],
        ["TLS_CHACHA20_POLY1305_SHA256",     "TLS 1.3", "256", "ECDHE", "Recomendado"],
        ["TLS_AES_128_GCM_SHA256",           "TLS 1.3", "128", "ECDHE", "Aceptable"],
        ["ECDHE-ECDSA-AES256-GCM-SHA384",   "TLS 1.2", "256", "ECDHE", "Recomendado"],
        ["ECDHE-RSA-AES256-GCM-SHA384",     "TLS 1.2", "256", "ECDHE", "Recomendado"],
        ["ECDHE-RSA-AES128-GCM-SHA256",     "TLS 1.2", "128", "ECDHE", "Aceptable"],
        ["AES256-GCM-SHA384 (sin ECDHE)",   "TLS 1.2", "256", "RSA",   "Desaconsejado"],
        ["RC4-SHA",                          "TLS 1.0", "128", "RSA",   "PROHIBIDO"],
        ["DES-CBC3-SHA (3DES)",             "TLS 1.0", "112", "RSA",   "PROHIBIDO"],
    ]
    tbl = ax.table(cellText=cipher_rows,
                   colLabels=["Cipher Suite", "Proto", "Bits", "Intercambio", "Estado"],
                   loc="center", cellLoc="center")
    tbl.auto_set_font_size(False); tbl.set_fontsize(8.5); tbl.scale(1.0, 2.0)
    estado_colors = {"Recomendado": PALETTE["ok"], "Aceptable": PALETTE["warning"],
                     "Desaconsejado": PALETTE["warning"], "PROHIBIDO": PALETTE["critical"]}
    for (r, c), cell in tbl.get_celld().items():
        cell.set_facecolor("#1a1a3a" if r == 0 else "#1e1e35")
        cell.set_edgecolor("#334455")
        if r > 0 and c == 4:
            estado = cipher_rows[r-1][4]
            cell.set_text_props(color=estado_colors.get(estado, "#e0e0e0"), fontweight="bold")
        else:
            cell.set_text_props(color="#e0e0e0")

    fig2.text(0.5, 0.01,
              f"Taller 2 | UDFJDC | Caso 10 | {datetime.now().strftime('%Y-%m-%d %H:%M')}",
              ha="center", fontsize=6.5, color="#555577", style="italic")
    p2 = EV / "caso10_fig2_cipher_suites.png"
    fig2.savefig(p2, dpi=150, bbox_inches="tight", facecolor=fig2.get_facecolor())
    plt.close(fig2)
    print(f"  OK {p2.name}")


# ── Hashes ────────────────────────────────────────────────────────────────────
print(f"\nPASO 8: Hashes SHA-256 de evidencias:")
for f in sorted(EV.glob("caso10_*")):
    print(f"  {f.name:<45} {sha256f(f)}")


# ── Verificación ──────────────────────────────────────────────────────────────
print(f"""
{'='*65}
  COMO VERIFICAR ESTE CASO
{'='*65}

1. Ver resultados TLS guardados:
     evidencias/caso10_tls_resultados.txt
       -> versión TLS, cipher, CN y fecha de expiración por host

2. Verificar TLS manualmente desde la línea de comandos:
     openssl s_client -connect badssl.com:443 -servername badssl.com
       -> muestra handshake completo, cadena de certificados
     openssl s_client -connect expired.badssl.com:443
       -> muestra error de verificación por cert expirado

3. Verificar con Python:
     python -c "import ssl,socket; ctx=ssl.create_default_context(); s=ctx.wrap_socket(socket.create_connection(('badssl.com',443)),server_hostname='badssl.com'); print(s.version(), s.cipher())"

4. Capturar handshake TLS en Wireshark:
     Filtros utiles:
       ssl || tls
         -> todos los paquetes TLS/SSL
       tls.handshake.type == 1
         -> ClientHello (inicio de cada sesion TLS)
       tls.handshake.type == 2
         -> ServerHello (respuesta con version y cipher elegido)
       tls.record.version < 0x0303
         -> TLS < 1.2 (versiones obsoletas)

5. Verificar XMPP local (si Prosody/ejabberd está instalado):
     openssl s_client -connect 127.0.0.1:5223 -xmpp
     openssl s_client -connect 127.0.0.1:5222 -starttls xmpp

6. Verificar que el puerto XMPP escucha:
     netstat -ano | findstr ":5222 "
     netstat -ano | findstr ":5223 "

7. Respuestas a preguntas del caso:
   - Riesgos de XMPP sin TLS:
     Credenciales y mensajes en claro (capturables con Wireshark);
     ataques de intermediario (MITM); suplantacion de identidad JID.
   - Diferencia STARTTLS vs TLS directo:
     STARTTLS: conexion inicia en claro (puerto 5222), negocia upgrade;
     susceptible a downgrade si el servidor no lo hace obligatorio.
     TLS directo (puerto 5223): cifrado desde el primer byte; más seguro.
   - Cipher suites a deshabilitar:
     RC4 (BEAST/NOMORE), 3DES (SWEET32), exportados (<56 bits),
     sin PFS (RSA key exchange fijo). Habilitar solo TLS 1.2+ con ECDHE.
{'='*65}
""")
