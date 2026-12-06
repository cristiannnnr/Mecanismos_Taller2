# -*- coding: utf-8 -*-
"""
verificar_indice_hashes.py - Informe de ejecucion, Taller 2 (UDFJDC)

Compara cada archivo de evidencias/ con el indice evidencias/00_INDICE_HASHES_v2.txt
(tamano y SHA-256) y clasifica el resultado:

  IDENTICO        el archivo coincide byte a byte con el indice.
  METADATO PNG    solo difiere por un bloque PNG auxiliar 'caBX' (credenciales de
                  contenido C2PA) anadido despues de calcular el indice; al quitar ese
                  bloque, tamano y SHA-256 coinciden con el indice. Los pixeles (IDAT)
                  no cambian.
  FIN DE LINEA    archivo de texto cuyo hash del indice se calculo con fin de linea
                  CRLF (Windows); al convertir LF -> CRLF coincide con el indice.
  DIFERENTE       no coincide de ninguna de las formas anteriores.

No modifica ningun archivo. Uso (desde la raiz del repositorio):
    python evidencias_ejecucion/verificar_indice_hashes.py
"""
import hashlib
import struct
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
EV = RAIZ / "evidencias"
INDICE = EV / "00_INDICE_HASHES_v2.txt"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def quitar_bloques_auxiliares(png: bytes, tipos=(b"caBX",)) -> bytes:
    """Devuelve el PNG sin los bloques indicados (no toca IHDR/IDAT/IEND)."""
    if png[:8] != b"\x89PNG\r\n\x1a\n":
        return png
    out, i = [png[:8]], 8
    while i < len(png):
        ln, typ = struct.unpack(">I4s", png[i:i + 8])
        fin = i + 12 + ln
        if typ not in tipos:
            out.append(png[i:fin])
        i = fin
    return b"".join(out)


def cargar_indice():
    idx = {}
    for linea in INDICE.read_text(encoding="utf-8").splitlines():
        p = linea.split()
        if len(p) == 3 and p[1].isdigit() and len(p[2]) == 64:
            idx[p[0]] = (int(p[1]), p[2])
    return idx


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    idx = cargar_indice()
    conteo = {"IDENTICO": 0, "METADATO PNG": 0, "FIN DE LINEA": 0, "DIFERENTE": 0, "FALTA": 0}
    print(f"Indice: {INDICE.relative_to(RAIZ)}  ({len(idx)} archivos)")
    print(f"{'Archivo':<42} {'Bytes':>9} {'Bytes indice':>12}  Resultado")
    print("-" * 92)
    for nombre, (tam_idx, sha_idx) in sorted(idx.items()):
        ruta = EV / nombre
        if not ruta.exists():
            conteo["FALTA"] += 1
            print(f"{nombre:<42} {'-':>9} {tam_idx:>12}  FALTA")
            continue
        b = ruta.read_bytes()
        if len(b) == tam_idx and sha(b) == sha_idx:
            res = "IDENTICO"
        else:
            sin = quitar_bloques_auxiliares(b)
            crlf = b.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            if sin != b and len(sin) == tam_idx and sha(sin) == sha_idx:
                res = "METADATO PNG"
            elif ruta.suffix == ".txt" and len(crlf) == tam_idx and sha(crlf) == sha_idx:
                res = "FIN DE LINEA"
            else:
                res = "DIFERENTE"
        conteo[res] += 1
        print(f"{nombre:<42} {len(b):>9} {tam_idx:>12}  {res}")
    print("-" * 92)
    print("Resumen: " + "   ".join(f"{k}={v}" for k, v in conteo.items()))
    ok = conteo["DIFERENTE"] == 0 and conteo["FALTA"] == 0
    print("Integridad del contenido: " + ("CONFIRMADA (ningun archivo con contenido distinto)" if ok
                                          else "NO CONFIRMADA"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
