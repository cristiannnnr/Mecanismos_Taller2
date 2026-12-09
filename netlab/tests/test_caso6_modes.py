"""Pruebas de selección DNS/NTP del Caso 6."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from ..scenarios.caso6 import Caso6UdpReflex
from ..scenarios.runner import run_inside


def _scenario(protocol: str) -> Caso6UdpReflex:
    scenario = object.__new__(Caso6UdpReflex)
    scenario.protocol = protocol
    scenario.count = 40
    scenario.amplify = 6
    return scenario


class TestCaso6ProtocolSelection(unittest.TestCase):
    def test_build_phases_selects_dns_ntp_or_both(self):
        expected = {
            "dns": ["línea base", "evento", "mitigación"],
            "ntp": [
                "NTP línea base", "NTP carga normal", "NTP limitación",
                "NTP recuperación", "NTP verificación",
            ],
            "both": [
                "línea base", "evento", "mitigación",
                "NTP línea base", "NTP carga normal", "NTP limitación",
                "NTP recuperación", "NTP verificación",
            ],
        }
        for protocol, names in expected.items():
            with self.subTest(protocol=protocol):
                phases = _scenario(protocol).build_phases()
                self.assertEqual([phase.name for phase in phases], names)

    def test_setup_starts_only_selected_services(self):
        expected = {
            "dns": ["netlab.services.dns_server"],
            "ntp": ["netlab.services.ntp_server"],
            "both": ["netlab.services.dns_server", "netlab.services.ntp_server"],
        }
        for protocol, modules in expected.items():
            with self.subTest(protocol=protocol):
                scenario = _scenario(protocol)
                with patch.object(scenario, "node_python") as node_python, \
                        patch("netlab.scenarios.caso6.time.sleep"):
                    scenario.setup()
                self.assertEqual([call.args[1] for call in node_python.call_args_list], modules)

    def test_setup_allows_server_to_answer_all_bounded_ntp_phases(self):
        scenario = _scenario("ntp")
        with patch.object(scenario, "node_python") as node_python, \
                patch("netlab.scenarios.caso6.time.sleep"):
            scenario.setup()
        call = node_python.call_args
        args = call.args
        self.assertIn("--max-requests", args)
        self.assertEqual(args[args.index("--max-requests") + 1], "80")
        self.assertTrue(call.kwargs["background"])
        self.assertTrue(call.kwargs["service"])

    def test_runner_forwards_protocol_to_caso6(self):
        captured = {}

        class FakeScenario:
            def __init__(self, **kwargs):
                captured.update(kwargs)

            def run(self):
                return 0

        with patch("netlab.scenarios.runner._load_scenario", return_value=FakeScenario):
            self.assertEqual(run_inside("caso6", ["--protocol", "ntp"]), 0)
        self.assertEqual(captured["protocol"], "ntp")


if __name__ == "__main__":
    unittest.main()
