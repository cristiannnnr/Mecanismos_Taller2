"""Servidor TLS de laboratorio para el Caso 10 (mensajería XMPP).

Presenta dos perfiles para auditar con `openssl`/`ssl`:

* ``vulnerable``: certificado autofirmado y VENCIDO, versión mínima TLS 1.0 (si
  la biblioteca lo permite), consola de administración en HTTP.
* ``hardened``: certificado vigente firmado por una CA de laboratorio, mínimo
  TLS 1.2, sin consola HTTP.

Es TLS directo en el puerto 5222 (no implementa el STARTTLS XML completo de
XMPP). Para un servidor real, el procedimiento con ``openssl s_client -starttls
xmpp`` queda documentado en el caso. Los certificados se generan al vuelo con
``cryptography`` en un directorio temporal.
"""
from __future__ import annotations

import argparse
import datetime as dt
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write(path: Path, key, cert) -> None:
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                          serialization.NoEncryption())
        + cert.public_bytes(serialization.Encoding.PEM)
    )


def make_vulnerable(cert_path: Path) -> None:
    """Autofirmado y vencido (notAfter en el pasado)."""
    key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(_name("lab.internal"))
            .issuer_name(_name("lab.internal"))          # autofirmado: issuer == subject
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=800))
            .not_valid_after(now - dt.timedelta(days=365))  # VENCIDO
            .sign(key, hashes.SHA256()))
    _write(cert_path, key, cert)


def make_hardened(cert_path: Path) -> None:
    """Firmado por una CA de laboratorio y vigente (cadena de confianza)."""
    ca_key = _key()
    now = dt.datetime.now(dt.timezone.utc)
    ca_cert = (x509.CertificateBuilder()
               .subject_name(_name("Lab Internal CA"))
               .issuer_name(_name("Lab Internal CA"))
               .public_key(ca_key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(days=1))
               .not_valid_after(now + dt.timedelta(days=365))
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
               .sign(ca_key, hashes.SHA256()))
    srv_key = _key()
    srv_cert = (x509.CertificateBuilder()
                .subject_name(_name("lab.internal"))
                .issuer_name(ca_cert.subject)             # firmado por la CA
                .public_key(srv_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=90))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("lab.internal")]), critical=False)
                .sign(ca_key, hashes.SHA256()))
    cert_path.write_bytes(
        srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                              serialization.NoEncryption())
        + srv_cert.public_bytes(serialization.Encoding.PEM)
        + ca_cert.public_bytes(serialization.Encoding.PEM)
    )


def _context(profile: str, cert_path: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path)
    if profile == "vulnerable":
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        except ValueError:
            pass
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def run(bind: str, port: int, profile: str, duration: float) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="xmpp_tls_"))
    cert = tmp / "server.pem"
    (make_vulnerable if profile == "vulnerable" else make_hardened)(cert)
    ctx = _context(profile, cert)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, port))
    srv.listen(16)
    srv.settimeout(0.5)
    stop = threading.Event()

    def _sig(*_a):
        stop.set()

    signal.signal(signal.SIGTERM, _sig)
    signal.signal(signal.SIGINT, _sig)
    print(f"[xmpp-tls] {profile} en {bind}:{port} (cert {'vencido autofirmado' if profile=='vulnerable' else 'CA lab vigente'})", flush=True)
    start = time.monotonic()
    while not stop.is_set() and time.monotonic() - start < duration:
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        try:
            tconn = ctx.wrap_socket(conn, server_side=True)
            tconn.send(b"<stream:features/>")
            tconn.close()
        except (ssl.SSLError, OSError):
            try:
                conn.close()
            except OSError:
                pass
    srv.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.services.xmpp_tls")
    ap.add_argument("--bind", default="192.168.50.30")
    ap.add_argument("--port", type=int, default=5222)
    ap.add_argument("--profile", choices=["vulnerable", "hardened"], default="vulnerable")
    ap.add_argument("--duration", type=float, default=40.0)
    args = ap.parse_args(argv)
    return run(args.bind, args.port, args.profile, args.duration)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
