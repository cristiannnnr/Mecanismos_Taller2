"""Ejecutor de pruebas de netlab (sustituye a ``pytest -m`` ya que no está).

    python -m netlab.tests.run fast   # unitarias, sin privilegios ni namespaces
    python -m netlab.tests.run lab    # integración en el laboratorio (rootless)
    python -m netlab.tests.run all    # todo

Las pruebas "lab" usan user namespaces (``unshare -rn``); si el kernel no lo
permite, se omiten solas.
"""
from __future__ import annotations

import sys
import unittest

FAST = [
    "netlab.tests.test_caso6_modes",
    "netlab.tests.test_ntp",
    "netlab.tests.test_net",
    "netlab.tests.test_filters",
    "netlab.tests.test_detectors",
    "netlab.tests.test_ui",
    "netlab.tests.test_labctl",
    "netlab.tests.test_live_view",
]
LAB = [
    "netlab.tests.test_lab",
    "netlab.tests.test_capture",
    "netlab.tests.test_scenarios",
]


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    which = argv[0] if argv else "fast"
    modules = {"fast": FAST, "lab": LAB, "all": FAST + LAB}.get(which)
    if modules is None:
        print(f"uso: python -m netlab.tests.run [fast|lab|all] (dado: {which})")
        return 2
    suite = unittest.TestSuite()
    loader = unittest.TestLoader()
    for mod in modules:
        suite.addTests(loader.loadTestsFromName(mod))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
