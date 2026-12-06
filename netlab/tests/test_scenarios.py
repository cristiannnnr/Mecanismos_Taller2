"""Tasks 8-18 — escenarios de caso de punta a punta (integración rootless).

Cada prueba levanta el lab en un user namespace, corre el escenario en modo
``--quick`` y comprueba el código de salida (aserciones de fase en verde) y que
se escribieron las evidencias. Se omiten si no hay user namespaces. Son lentas
(cada escenario tarda segundos); constituyen el conjunto de integración "lab".
"""
from __future__ import annotations

import shutil
import unittest

from .. import config
from ..lab import runner

_HAVE_NS = runner.rootless_available()


def _run_scenario(name: str, *extra: str, timeout: float = 200):
    args = ["scenario", name, "--quick", *extra]
    return runner.rootless_python_capture("netlab.lab._inside", *args, timeout=timeout)


def _evidence_ok(case: str) -> bool:
    d = config.EVIDENCIAS_VIVO / case
    return (d / f"{case}_captura.pcap").exists() and (d / f"{case}_ficha.md").exists()


@unittest.skipUnless(_HAVE_NS, "requiere user namespaces (unshare -rn)")
class TestScenariosEndToEnd(unittest.TestCase):
    def _run(self, case: str, needle: str, *extra: str):
        """Corre el escenario y comprueba código 0, que ``needle`` aparezca y las evidencias."""
        shutil.rmtree(config.EVIDENCIAS_VIVO / case, ignore_errors=True)
        res = _run_scenario(case, *extra)
        self.assertEqual(res.returncode, 0, f"{case} falló:\n{res.stdout[-1500:]}\n{res.stderr[-800:]}")
        self.assertIn(needle, res.stdout, f"{case}: no se encontró {needle!r}")
        self.assertTrue(_evidence_ok(case), f"{case}: faltan evidencias")

    def test_caso7_icmp(self):
        self._run("caso7", "LAB-07")

    def test_caso7_tunnel_variant_is_distinguished_from_flood(self):
        """Mismo volumen que la inundación, pero la entropía alta lo clasifica como túnel."""
        self._run("caso7", "compatible con túnel", "--variant", "tunnel")

    def test_caso5_inject_variant_differs_from_timeout(self):
        """Un RST con secuencia fuera de ventana NO debe parecer un timeout legítimo."""
        self._run("caso5", "0 de 6", "--variant", "inject")
        res = _run_scenario("caso5", "--variant", "inject")
        self.assertIn("LAB-05", res.stdout, "la inyección debe levantar alerta, no pasar por timeout")

    def test_caso1_synflood(self):
        self._run("caso1", "LAB-01")

    def test_caso8_portscan(self):
        self._run("caso8", "LAB-08")

    def test_caso5_reset(self):
        self._run("caso5", "seq válido")

    def test_caso2_dns(self):
        self._run("caso2", "LAB-02")

    def test_caso6_reflex(self):
        self._run("caso6", "LAB-06")

    def test_caso3_services(self):
        self._run("caso3", "Servicios críticos")

    def test_caso4_ml(self):
        self._run("caso4", "Isolation Forest")

    def test_caso9_siem(self):
        self._run("caso9", "score 76")

    def test_caso10_xmpp(self):
        self._run("caso10", "FALLA")

    def test_caso10_hardened_variant_passes_the_audit(self):
        self._run("caso10", "APROBADO", "--variant", "hardened")

    def test_parte2(self):
        self._run("parte2", "403")


if __name__ == "__main__":
    unittest.main()
