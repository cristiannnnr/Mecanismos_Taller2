"""Auditoría TLS para el Caso 10.

Se conecta al servidor (sin validar, para poder leer certificados vencidos o
autofirmados), extrae subject/issuer/vigencia, la versión TLS negociada y la
suite, y comprueba si se aceptan versiones obsoletas. Devuelve un checklist.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import socket
import ssl
import sys

from cryptography import x509


def _peer_cert(host: str, port: int, timeout: float = 4.0):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            return x509.load_der_x509_certificate(der), tls.version(), tls.cipher()


def _accepts_old_tls(host: str, port: int) -> bool:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        with socket.create_connection((host, port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                return tls.version() in ("TLSv1", "TLSv1.1")
    except (ssl.SSLError, OSError, ValueError):
        return False


def audit(host: str, port: int) -> dict:
    result: dict = {"host": host, "port": port, "reachable": False, "checks": {}}
    try:
        cert, version, cipher = _peer_cert(host, port)
    except OSError as exc:
        result["error"] = str(exc)
        return result
    result["reachable"] = True
    now = dt.datetime.now(dt.timezone.utc)
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()
    self_signed = subject == issuer
    expired = not (not_before <= now <= not_after)
    old_tls = _accepts_old_tls(host, port)
    result.update(version=version, cipher=cipher[0] if cipher else None,
                  subject=subject, issuer=issuer,
                  not_after=not_after.isoformat(), expired=expired, self_signed=self_signed)
    result["checks"] = {
        "TLS >= 1.2 (conexión actual)": (version in ("TLSv1.2", "TLSv1.3")),
        "No acepta TLS 1.0/1.1": (not old_tls),
        "Certificado vigente": (not expired),
        "Cadena de confianza (no autofirmado)": (not self_signed),
        "Nombre coincide (lab.internal)": ("lab.internal" in subject.lower()),
    }
    result["veredicto"] = "APROBADO" if all(result["checks"].values()) else "FALLA"
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netlab.tools.tls_audit")
    ap.add_argument("--host", default="192.168.50.30")
    ap.add_argument("--port", type=int, default=5222)
    args = ap.parse_args(argv)
    print(json.dumps(audit(args.host, args.port), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
