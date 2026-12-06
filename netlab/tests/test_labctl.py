"""Laboratorio persistente (``netlab lab up|down``): privilegios, rollback e idempotencia.

No se puede usar ``sudo`` en las pruebas, así que se inyecta un ejecutor falso que
registra los comandos y falla donde se le indique. Eso comprueba la lógica que hace
que ``lab up`` no deje un laboratorio a medias; los comandos reales son los mismos
que ya prueban ``test_lab`` (topología) y los tests de integración rootless.
"""
from __future__ import annotations

import subprocess
import unittest
from unittest import mock

from .. import config
from ..lab import labctl


def _cp(rc: int = 0, err: str = "") -> "subprocess.CompletedProcess[str]":
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout="", stderr=err)


class FakeExec:
    """Ejecutor que registra comandos y falla en los que cumplan ``fail_when``."""

    def __init__(self, fail_when=None, err="RTNETLINK answers: Operation not permitted"):
        self.calls: list[list[str]] = []
        self.fail_when = fail_when or (lambda cmd: False)
        self.err = err

    def __call__(self, cmd):
        self.calls.append(list(cmd))
        if self.fail_when(cmd):
            return _cp(1, self.err)
        # 'ip link show <if>' (restos de interfaces) y el ping de salud: por defecto, éxito.
        if cmd[:3] == ["ip", "link", "show"]:
            return _cp(1, "Device does not exist")  # sin interfaces sueltas
        return _cp(0)


class TestAcquirePrivileges(unittest.TestCase):
    def test_root_needs_no_sudo(self):
        with mock.patch.object(labctl, "is_root", return_value=True):
            self.assertEqual(labctl.acquire_privileges(), [])

    def test_passwordless_sudo(self):
        with mock.patch.object(labctl, "is_root", return_value=False), \
             mock.patch.object(labctl.runner, "sudo_passwordless", return_value=True):
            self.assertEqual(labctl.acquire_privileges(), ["sudo", "-n"])

    def test_interactive_prompts_for_password_with_sudo_v(self):
        """Con terminal, debe LLAMAR a 'sudo -v' (que pide la contraseña) y no rendirse."""
        with mock.patch.object(labctl, "is_root", return_value=False), \
             mock.patch.object(labctl.runner, "sudo_passwordless", return_value=False), \
             mock.patch.object(labctl.runner, "which", return_value="/usr/bin/sudo"), \
             mock.patch.object(labctl.subprocess, "call", return_value=0) as call:
            prefix = labctl.acquire_privileges(interactive=True)
        call.assert_called_once_with(["sudo", "-v"])
        self.assertEqual(prefix, ["sudo"])

    def test_wrong_password_returns_none(self):
        with mock.patch.object(labctl, "is_root", return_value=False), \
             mock.patch.object(labctl.runner, "sudo_passwordless", return_value=False), \
             mock.patch.object(labctl.runner, "which", return_value="/usr/bin/sudo"), \
             mock.patch.object(labctl.subprocess, "call", return_value=1):
            self.assertIsNone(labctl.acquire_privileges(interactive=True))

    def test_no_terminal_returns_none_without_prompting(self):
        with mock.patch.object(labctl, "is_root", return_value=False), \
             mock.patch.object(labctl.runner, "sudo_passwordless", return_value=False), \
             mock.patch.object(labctl.subprocess, "call") as call:
            self.assertIsNone(labctl.acquire_privileges(interactive=False))
        call.assert_not_called()


class TestUp(unittest.TestCase):
    def setUp(self):
        # Sin laboratorio persistente previo.
        p = mock.patch.object(labctl, "_present", return_value=[])
        p.start()
        self.addCleanup(p.stop)

    def test_up_builds_everything_including_span_mirror(self):
        ex = FakeExec()
        with mock.patch.object(labctl, "_next_steps"):
            rc = labctl.cmd_up(executor=ex)
        self.assertEqual(rc, 0)
        flat = [" ".join(c) for c in ex.calls]
        for ns in [config.LAB_BRIDGE] + [n.name for n in config.NODES.values()]:
            self.assertTrue(any(f"netns add {ns}" in f for f in flat), ns)
        # El puerto espejo es lo que hace que Wireshark/tcpdump vean algo.
        self.assertTrue(any("link add span type dummy" in f for f in flat), "falta el puerto espejo")
        self.assertTrue(any("mirred" in f for f in flat))

    def test_failure_triggers_rollback_and_reports_command(self):
        ex = FakeExec(fail_when=lambda c: c[:5] == ["ip", "netns", "exec", "lab-xmpp", "ip"]
                      and "addr" in c)
        printed: list[str] = []
        with mock.patch.object(labctl, "_print", side_effect=printed.append):
            rc = labctl.cmd_up(executor=ex)
        self.assertEqual(rc, 1)
        flat = [" ".join(c) for c in ex.calls]
        # Hubo rollback: se intentó borrar los namespaces tras el fallo.
        self.assertTrue(any("netns del lab-sw" in f for f in flat), "sin rollback")
        # Y se le dijo al usuario QUÉ comando falló y por qué.
        text = "\n".join(printed)
        self.assertIn("lab-xmpp", text)
        self.assertIn("Operation not permitted", text)

    def test_sysctl_failures_are_tolerated(self):
        """bridge-nf-call-* puede no existir si br_netfilter no está cargado."""
        ex = FakeExec(fail_when=lambda c: "sysctl" in c)
        with mock.patch.object(labctl, "_next_steps"):
            self.assertEqual(labctl.cmd_up(executor=ex), 0)

    def test_up_is_idempotent_when_lab_already_healthy(self):
        expected = labctl.expected_namespaces()
        ex = FakeExec()
        with mock.patch.object(labctl, "_present", return_value=list(expected)), \
             mock.patch.object(labctl, "_next_steps"):
            rc = labctl.cmd_up(executor=ex)
        self.assertEqual(rc, 0)
        built = [c for c in ex.calls if c[:3] == ["ip", "netns", "add"]]
        self.assertEqual(built, [], "no debe reconstruir un laboratorio sano")

    def test_up_repairs_partial_leftovers(self):
        ex = FakeExec()
        with mock.patch.object(labctl, "_present", return_value=["lab-sw", "lab-gw"]), \
             mock.patch.object(labctl, "_next_steps"):
            rc = labctl.cmd_up(executor=ex)
        self.assertEqual(rc, 0)
        flat = [" ".join(c) for c in ex.calls]
        first_add = next(i for i, f in enumerate(flat) if "netns add" in f)
        first_del = next(i for i, f in enumerate(flat) if "netns del" in f)
        self.assertLess(first_del, first_add, "debe limpiar los restos ANTES de reconstruir")


class TestDown(unittest.TestCase):
    def test_down_removes_namespaces_and_stray_interfaces(self):
        # Simula que un intento anterior dejó 'v-gw' suelto en el namespace raíz y que
        # el namespace 'lab-sw' desaparece cuando se ejecuta 'ip netns del lab-sw'.
        state = {"present": ["lab-sw"]}

        class Ex(FakeExec):
            def __call__(self, cmd):
                self.calls.append(list(cmd))
                if cmd[:3] == ["ip", "link", "show"]:
                    return _cp(0 if cmd[3] == "v-gw" else 1)
                if cmd[:4] == ["ip", "netns", "del", "lab-sw"]:
                    state["present"] = []
                return _cp(0)

        ex = Ex()
        with mock.patch.object(labctl, "_present", side_effect=lambda: list(state["present"])):
            rc = labctl.cmd_down(executor=ex)
        self.assertEqual(rc, 0)
        self.assertIn(["ip", "link", "del", "v-gw"], ex.calls)
        self.assertIn(["ip", "netns", "del", "lab-sw"], ex.calls)

    def test_down_without_lab_does_not_ask_for_sudo(self):
        with mock.patch.object(labctl, "_present", return_value=[]), \
             mock.patch.object(labctl, "_root_ns_leftovers", return_value=[]), \
             mock.patch.object(labctl, "acquire_privileges") as acquire:
            self.assertEqual(labctl.cmd_down(), 0)
        acquire.assert_not_called()


class TestViewCommands(unittest.TestCase):
    def test_feeder_reads_span_inside_switch_namespace(self):
        feeder, viewer = labctl.view_commands("tcpdump", ["sudo"])
        self.assertEqual(feeder[0], "sudo")
        self.assertIn("lab-sw", feeder)
        self.assertIn("span", feeder)
        self.assertIn("-Z", feeder)       # root dentro del namespace (no baja a 'tcpdump')
        self.assertEqual(feeder[-2:], ["-w", "-"])
        self.assertEqual(viewer[0], "tcpdump")

    def test_tshark_uses_file_mode_stdin_not_dumpcap(self):
        """'tshark -i -' pasa por dumpcap (sin permiso sin el grupo); '-r -' no."""
        _, viewer = labctl.view_commands("tshark", [])
        self.assertIn("-r", viewer)
        self.assertNotIn("-i", viewer)


if __name__ == "__main__":
    unittest.main()
