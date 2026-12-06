"""Task 7 — captura en vivo por el puerto espejo y muestreador de componentes.

Integración rootless: construye el lab, replica el tráfico al puerto espejo,
captura con el agente y comprueba que el agente y ``tcpdump -r`` coinciden, y
que el muestreador ve la fdb y el ARP. Se omite si no hay user namespaces.
"""
from __future__ import annotations

import json
import unittest

from ..capture import bridge, mirror, sampler
from ..capture.agent import ETH_P_ALL, CaptureAgent
from ..lab import runner


class TestMirrorCommands(unittest.TestCase):
    def test_span_setup_covers_all_ports(self):
        from .. import config
        cmds = mirror.setup_commands()
        flat = [" ".join(c) for c in cmds]
        self.assertTrue(any("link add span type dummy" in f for f in flat))
        for n in config.NODES.values():
            self.assertTrue(any(f"dev {n.veth_host}" in f and "mirred" in f for f in flat), n.veth_host)


class TestBridgeCommands(unittest.TestCase):
    def test_tcpdump_uses_z_root(self):
        argv = bridge.tcpdump_argv(display_filter="icmp")
        self.assertIn("-Z", argv)
        self.assertIn("root", argv)
        self.assertIn("icmp", argv)

    def test_status_reports_tcpdump(self):
        st = bridge.external_tools_status()
        self.assertIn("tcpdump", st)


class TestSamplerAllowlist(unittest.TestCase):
    def test_rejects_unknown(self):
        with self.assertRaises(KeyError):
            sampler.sample("rm -rf /")  # no está en la lista blanca

    def test_known_names(self):
        self.assertIn("nft_ruleset", sampler.available())
        self.assertIn("bridge_fdb", sampler.available())


class TestAgentConstants(unittest.TestCase):
    def test_eth_p_all(self):
        self.assertEqual(ETH_P_ALL, 0x0003)

    def test_agent_init(self):
        a = CaptureAgent("span")
        self.assertEqual(a.seen, 0)
        self.assertEqual(a.dropped, 0)


@unittest.skipUnless(runner.rootless_available(), "requiere user namespaces (unshare -rn)")
class TestLiveCapture(unittest.TestCase):
    def test_span_capture_matches_tcpdump(self):
        res = runner.rootless_python_capture("netlab.lab._inside", "probe", timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        data = json.loads(res.stdout)
        self.assertGreaterEqual(data["icmp"], 8, data)          # 4 req + 4 reply
        self.assertEqual(data["agent_frames"], data["tcpdump_frames"], data)
        self.assertTrue(data["fdb_ok"], data)
        self.assertTrue(data["arp_ok"], data)


if __name__ == "__main__":
    unittest.main()
