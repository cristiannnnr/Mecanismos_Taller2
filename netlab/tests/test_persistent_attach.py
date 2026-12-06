"""Modo persistente emulado: ``lab up`` + ``scenario --attach`` + ``lab down``.

Sin ``sudo`` no se puede probar el lab persistente real, pero un user namespace da
"root" con ``ip netns``. Aquí se ejecuta la MISMA secuencia que ``labctl.cmd_up`` (los
mismos comandos reales, aplicados con el mismo ``apply_commands``), luego el escenario
como proceso aparte con ``--attach`` (como hace ``run --persistent``) y por último
``labctl.cmd_down``. Cubre: espejo creado por 'up' y no duplicado por el escenario,
estado limpio entre casos y desmontaje total.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import unittest

from .. import config
from ..lab import runner

_HAVE_NS = runner.rootless_available()

# Programa que corre DENTRO de un user namespace nuevo ("root" emulado).
_DRIVER = textwrap.dedent('''
    import json, subprocess, sys
    from unittest import mock
    from netlab import config
    from netlab.lab import labctl, _inside

    # 'ip netns' necesita su /run/netns privado en este mount namespace.
    subprocess.run(["mount", "--make-rprivate", "/"], capture_output=True)
    subprocess.run(["mkdir", "-p", "/run/netns"], capture_output=True)
    subprocess.run(["mount", "-t", "tmpfs", "none", "/run/netns"], capture_output=True)

    def ex(cmd):
        return subprocess.run(cmd, capture_output=True, text=True)

    out = {}
    # 1) lab up (lógica real de labctl, sin sudo porque ya somos root aquí)
    with mock.patch.object(labctl, "_present", side_effect=lambda: [
            l.split()[0] for l in ex(["ip", "netns", "list"]).stdout.splitlines() if l.strip()]):
        out["up_rc"] = labctl.cmd_up(executor=ex)
        out["span_after_up"] = ex(["ip", "netns", "exec", "lab-sw", "ip", "link", "show", "span"]).returncode
        out["mirror_filters_after_up"] = ex(
            ["ip", "netns", "exec", "lab-sw", "tc", "filter", "show", "dev", "v-web", "ingress"]
        ).stdout.count("mirred")

        # 2) un caso con --attach, como proceso aparte (igual que run --persistent)
        res = subprocess.run([sys.executable, "-m", "netlab.lab._inside", "scenario", "caso7",
                              "--quick", "--attach"], capture_output=True, text=True)
        out["scenario_rc"] = res.returncode
        out["scenario_tail"] = res.stdout[-600:]
        out["mirror_filters_after_run"] = ex(
            ["ip", "netns", "exec", "lab-sw", "tc", "filter", "show", "dev", "v-web", "ingress"]
        ).stdout.count("mirred")
        out["lab_survived_scenario"] = len([l for l in ex(["ip", "netns", "list"]).stdout.splitlines() if l.strip()])

        # 3) segundo caso en el MISMO lab: no debe heredar la mitigación nft del primero
        ex(["ip", "netns", "exec", "lab-web", "nft", "add", "table", "inet", "residuo"])
        res2 = subprocess.run([sys.executable, "-m", "netlab.lab._inside", "scenario", "caso7",
                               "--quick", "--attach"], capture_output=True, text=True)
        out["second_rc"] = res2.returncode
        out["ruleset_after"] = ex(["ip", "netns", "exec", "lab-web", "nft", "list", "ruleset"]).stdout.strip()

        # 4) lab down
        out["down_rc"] = labctl.cmd_down(executor=ex)
        out["left_after_down"] = len([l for l in ex(["ip", "netns", "list"]).stdout.splitlines() if l.strip()])
    print("RESULT" + json.dumps(out))
''')


@unittest.skipUnless(_HAVE_NS, "requiere user namespaces (unshare -rn)")
class TestPersistentAttach(unittest.TestCase):
    def test_up_attach_run_down(self):
        res = subprocess.run(
            ["unshare", "-rnm", sys.executable, "-c", _DRIVER],
            capture_output=True, text=True, timeout=240,
            env={**os.environ, "PYTHONPATH": str(config.REPO_ROOT)},
        )
        line = next((ln for ln in res.stdout.splitlines() if ln.startswith("RESULT")), None)
        self.assertIsNotNone(line, f"sin resultado:\n{res.stdout[-1500:]}\n{res.stderr[-1500:]}")
        out = json.loads(line[len("RESULT"):])

        self.assertEqual(out["up_rc"], 0, out)
        self.assertEqual(out["span_after_up"], 0, "lab up debe crear el puerto espejo 'span'")
        self.assertEqual(out["mirror_filters_after_up"], 1, out)
        # El escenario con --attach corre y NO duplica el espejo (si lo duplicara, cada paquete saldría 2 veces)
        self.assertEqual(out["scenario_rc"], 0, out["scenario_tail"])
        self.assertEqual(out["mirror_filters_after_run"], 1,
                         "el escenario duplicó el puerto espejo: cada paquete se capturaría dos veces")
        self.assertEqual(out["lab_survived_scenario"], 7, "el escenario no debe desmontar el lab persistente")
        self.assertEqual(out["second_rc"], 0)
        self.assertNotIn("residuo", out["ruleset_after"], "el caso heredó reglas nft del anterior")
        self.assertEqual(out["down_rc"], 0)
        self.assertEqual(out["left_after_down"], 0, "lab down dejó namespaces")


if __name__ == "__main__":
    unittest.main()
