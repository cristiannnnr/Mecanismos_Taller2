"""Permite ejecutar el paquete con ``python -m netlab``."""
from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
