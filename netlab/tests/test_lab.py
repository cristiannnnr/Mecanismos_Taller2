"""Task 6 — topología del laboratorio: generación de comandos y selftest rootless.

Las pruebas de integración usan user namespaces sin privilegios (``unshare``),
por lo que corren sin root cuando el kernel lo permite; si no, se omiten.
"""
from __future__ import annotations

import json
import unittest

from .. import config
from ..lab import runner
from ..lab.topology import build_commands, expected_namespaces, teardown_commands


class TestTopologyCommands(unittest.TestCase):
    def test_namespaces_created(self):
        cmds = build_commands()
        added = [c[3] for c in cmds if c[:3] == ["ip", "netns", "add"]]
        self.assertIn("lab-sw", added)
        for n in config.NODES.values():
            self.assertIn(n.name, added)
        self.assertEqual(len(added), 7)  # switch + 6 nodos

    def test_each_node_has_ip_and_mac(self):
        cmds = build_commands()
        flat = [" ".join(c) for c in cmds]
        for n in config.NODES.values():
            self.assertTrue(any(f"address {n.mac}" in f for f in flat), n.mac)
            self.assertTrue(any(f"addr add {n.ip}/{config.PREFIXLEN}" in f for f in flat), n.ip)

    def test_gateway_no_forward(self):
        flat = [" ".join(c) for c in build_commands()]
        self.assertTrue(any("net.ipv4.ip_forward=0" in f for f in flat))

    def test_no_default_route_on_gateway(self):
        # El gateway no debe recibir ruta por defecto hacia sí mismo.
        gw = config.NODES["gw"].name
        for c in build_commands():
            if c[:3] == ["ip", "netns", "exec"] and c[3] == gw:
                self.assertNotIn("default", c)

    def test_teardown_removes_all(self):
        td = [" ".join(c) for c in teardown_commands()]
        for ns in expected_namespaces():
            self.assertTrue(any(ns in t and "del" in t for t in td), ns)


@unittest.skipUnless(runner.rootless_available(), "requiere user namespaces (unshare -rn)")
class TestRootlessSelftest(unittest.TestCase):
    def _run_selftest(self):
        res = runner.rootless_python_capture("netlab.lab._inside", "selftest", timeout=90)
        self.assertEqual(res.returncode, 0, res.stderr)
        return json.loads(res.stdout)

    def test_connectivity_and_isolation(self):
        data = self._run_selftest()
        self.assertTrue(data["ok"], data.get("errors"))
        self.assertTrue(all(data["ping"].values()), data["ping"])
        self.assertTrue(data["isolation"]["internet_unreachable"])

    def test_expected_addresses(self):
        data = self._run_selftest()
        for short, node in config.NODES.items():
            self.assertIn(node.ip, data["nodes"][short])

    def test_repeated_runs_leave_no_leftovers(self):
        # Cada selftest levanta y destruye su propio namespace efímero; tras dos
        # ejecuciones no debe quedar ningún namespace lab-* persistente.
        self._run_selftest()
        self._run_selftest()
        leftovers = [ns for ns in runner.ip_netns_list() if ns in expected_namespaces()]
        self.assertEqual(leftovers, [], f"namespaces huérfanos: {leftovers}")


if __name__ == "__main__":
    unittest.main()
